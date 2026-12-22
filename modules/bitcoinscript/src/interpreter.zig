// SPDX-License-Identifier: MIT
//! The Bitcoin Script stack machine (`EvalScript` in Bitcoin Core
//! `script/interpreter.cpp`): parses and executes one script against a
//! caller-supplied main stack (+ a fresh altstack per call, matching
//! Bitcoin Core — the altstack does NOT persist across the scriptSig →
//! scriptPubKey → (P2SH-redeem/witness-script) chain the way the main
//! stack does; `verify.zig` owns that chaining).
//!
//! ## Threat model
//!
//! `script` is UNTRUSTED, attacker-controlled bytes. Every consensus DoS
//! bound (`limits.zig`) is enforced before the resource it bounds is
//! consumed (push-size checked before allocating, op-count/stack-size
//! checked before executing the opcode that would exceed them) — this
//! module never panics, infinite-loops (scripts have no jumps/loops, only
//! forward-only `IF`/`ELSE`/`ENDIF` structuring, so termination is
//! immediate from `script.len` being finite and bounded), or allocates
//! unboundedly on hostile input.
//!
//! ## Allocator contract
//!
//! `allocator` is assumed arena-like: every pushed/computed byte buffer
//! this module allocates (`allocator.dupe`/`ArrayList.append`) is owned by
//! the caller's arena and bulk-freed after the whole `verifyScript` call
//! completes — `eval` never frees an individual allocation. This keeps
//! duplication (`OP_DUP`/`OP_2DUP`/`OP_PICK`/…, which alias an existing
//! stack slice rather than copying it) and multisig's must-extract-before-
//! shrink pattern (below) sound without per-element refcounting.

const std = @import("std");
const Allocator = std.mem.Allocator;
const bitcointx = @import("bitcointx");
const opcodes = @import("opcodes.zig");
const number = @import("number.zig");
const limits = @import("limits.zig");
const flags_mod = @import("flags.zig");
const sigcheck = @import("sigcheck.zig");
const txctx = @import("txctx.zig");
const tapscript = @import("tapscript.zig");
const ripemd160 = @import("ripemd160");

pub const ExecData = tapscript.ExecData;

pub const ScriptFlags = flags_mod.ScriptFlags;
pub const SigVersion = txctx.SigVersion;
pub const TxContext = txctx.TxContext;
const Opcode = opcodes.Opcode;

pub const EvalError = error{
    ScriptSize,
    PushSize,
    OpCount,
    StackSize,
    SigCount,
    PubkeyCount,
    BadOpcode,
    DisabledOpcode,
    InvalidStackOperation,
    InvalidAltstackOperation,
    UnbalancedConditional,
    NegativeLocktime,
    UnsatisfiedLocktime,
    MinimalData,
    MinimalIf,
    EvalFalse,
    OpReturn,
    Verify,
    Equalverify,
    Checksigverify,
    Checkmultisigverify,
    Numequalverify,
    DiscourageUpgradableNops,
    SigNullfail,
    /// BIP147: `OP_CHECKMULTISIG`'s dummy stack element was non-empty.
    SigNulldummy,
    /// BIP342: a tapscript CHECKSIG-family opcode's public key was the empty
    /// vector (an immediate, unconditional script failure).
    Pubkeytype,
    /// BIP342: the per-input validation-weight (sigops) budget went below
    /// zero after an executed signature check.
    TapscriptValidationWeight,
    /// BIP342 policy (`discourage_upgradable_pubkeytype`): a tapscript
    /// CHECKSIG-family opcode used an unknown (not 32-byte) public key type.
    DiscourageUpgradablePubkeytype,
    /// BIP342 policy (`discourage_op_success`): the tapscript leaf contains
    /// an `OP_SUCCESSx` opcode.
    DiscourageOpSuccess,
    /// Bitcoin Core `SCRIPT_ERR_SIG_FINDANDDELETE` (`const_scriptcode`
    /// policy): the signature being checked was found in the scriptCode it
    /// signs, so `FindAndDelete` removed it — the legacy quirk this flag
    /// exists to make visible.
    SigFindanddelete,
    /// Bitcoin Core `SCRIPT_ERR_OP_CODESEPARATOR` (`const_scriptcode`
    /// policy): `OP_CODESEPARATOR` appeared in a non-witness script.
    OpCodeseparator,
    /// Catch-all for conditions Bitcoin Core itself folds into
    /// `SCRIPT_ERR_UNKNOWN_ERROR` (a `CScriptNum` construction that
    /// overflows or is non-minimal — distinct from the dedicated
    /// `MinimalData` class, which is push-*opcode* minimality only).
    UnknownError,
} || sigcheck.SigCheckError || bitcointx.legacy.LegacyError || bitcointx.bip143.Bip143Error || tapscript.SchnorrError;

const Stack = std.ArrayList([]const u8);

pub const Instruction = struct { opcode: u8, data: ?[]const u8, next: usize };

/// Reads one instruction at `script[i..]`: a bare opcode, or (for the
/// `0x00..0x4e` range) a data push whose length prefix shape depends on the
/// opcode byte itself. Shared by the main eval loop AND `scriptCodeFor`'s
/// `OP_CODESEPARATOR` removal pass, so both walk the exact same push-length
/// rules (a correctness requirement — see that function's doc comment).
pub fn readInstruction(script: []const u8, i: usize) EvalError!Instruction {
    // Public API, and `i` is the caller's. Core's `GetOp` is `if (pc >=
    // end()) return false;` — an out-of-range cursor is a failed decode, not
    // an out-of-bounds read. Every in-repo caller happens to be inside the
    // script already (`isExactPush` even pre-checks for the empty case), so
    // this is not reachable from the wire today; unguarded it was an OOB
    // index plus an `i + 1` that overflows at `maxInt(usize)`.
    if (i >= script.len) return error.BadOpcode;
    const op = script[i];
    var pos = i + 1;
    if (op <= 0x4e) {
        var len: usize = undefined;
        // Every remaining bound is written as a subtraction on `script.len`.
        // `pos <= script.len` holds at each step, so the difference cannot
        // wrap — whereas `pos + len > script.len` adds an attacker-supplied
        // `u32` (`OP_PUSHDATA4`) to `pos`, which cannot wrap on the 64-bit
        // targets this repo builds but would on any future 32-bit one, and a
        // wrapped sum turns this guard into an out-of-bounds slice.
        if (op < 0x4c) {
            len = op;
        } else if (op == 0x4c) {
            if (script.len - pos < 1) return error.BadOpcode;
            len = script[pos];
            pos += 1;
        } else if (op == 0x4d) {
            if (script.len - pos < 2) return error.BadOpcode;
            len = std.mem.readInt(u16, script[pos..][0..2], .little);
            pos += 2;
        } else {
            if (script.len - pos < 4) return error.BadOpcode;
            len = std.mem.readInt(u32, script[pos..][0..4], .little);
            pos += 4;
        }
        if (script.len - pos < len) return error.BadOpcode;
        const data = script[pos .. pos + len];
        pos += len;
        return .{ .opcode = op, .data = data, .next = pos };
    }
    return .{ .opcode = op, .data = null, .next = pos };
}

/// Bitcoin Core `CheckMinimalPush`: the opcode chosen to push `data` must
/// be the shortest one capable of encoding it.
fn checkMinimalPush(opcode: u8, data: []const u8) bool {
    if (data.len == 0) return opcode == 0x00;
    if (data.len == 1 and data[0] >= 1 and data[0] <= 16) return opcode == 0x50 + data[0];
    if (data.len == 1 and data[0] == 0x81) return opcode == 0x4f;
    if (data.len <= 75) return opcode == data.len;
    if (data.len <= 255) return opcode == 0x4c;
    if (data.len <= 65535) return opcode == 0x4d;
    return opcode == 0x4e;
}

/// Bitcoin Core `CScript() << data` (`CScript::AppendDataSize` +
/// `AppendData`): the CANONICAL push of `data`, which is what
/// `FindAndDelete` searches for — deliberately independent of however the
/// signature happened to be pushed on the stack. A signature pushed with a
/// non-minimal `OP_PUSHDATA1` prefix in the scriptCode therefore does NOT
/// match, and Core's `tx_invalid.json` pins exactly that ("FindAndDelete …
/// will only remove if it uses the same pushdata prefix as is standard").
fn canonicalPush(allocator: Allocator, data: []const u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    if (data.len < 0x4c) {
        try out.append(allocator, @intCast(data.len));
    } else if (data.len <= 0xff) {
        try out.append(allocator, 0x4c);
        try out.append(allocator, @intCast(data.len));
    } else if (data.len <= 0xffff) {
        try out.append(allocator, 0x4d);
        var lb: [2]u8 = undefined;
        std.mem.writeInt(u16, &lb, @intCast(data.len), .little);
        try out.appendSlice(allocator, &lb);
    } else {
        try out.append(allocator, 0x4e);
        var lb: [4]u8 = undefined;
        std.mem.writeInt(u32, &lb, @intCast(data.len), .little);
        try out.appendSlice(allocator, &lb);
    }
    try out.appendSlice(allocator, data);
    return out.toOwnedSlice(allocator);
}

pub const FindAndDeleteResult = struct {
    /// `script` itself when nothing was found (Core leaves the script
    /// untouched unless `nFound > 0`); otherwise a freshly allocated copy.
    script: []const u8,
    found: usize,
};

/// Bitcoin Core `FindAndDelete(CScript& script, const CScript& b)`
/// (`script/interpreter.cpp`) — transcribed including the parts that look
/// like bugs and are consensus:
///
/// - matches are only attempted at positions its `GetOp` walk reaches, so a
///   byte sequence *inside* a push's payload never matches ("doesn't match
///   'inside' opcodes"), but after a deletion the walk simply resumes at the
///   new offset — which can re-anchor the instruction boundaries and expose
///   bytes that were payload before (Core's own test: deleting `03` from
///   `0302ff030302ff03` leaves `02ff03 02ff03`, two *different* pushes);
/// - deletion is greedy at one position (`while … std::equal`) but the outer
///   walk is single-pass, so `OP_0 OP_0 OP_1 OP_1` minus `OP_0 OP_1` yields
///   `OP_0 OP_1`, not the empty script;
/// - when the walk hits an undecodable push it stops and the remainder is
///   copied RAW, so an invalid trailing push can still be deleted;
/// - an empty pattern deletes nothing.
pub fn findAndDelete(allocator: Allocator, script: []const u8, pattern: []const u8) Allocator.Error!FindAndDeleteResult {
    if (pattern.len == 0) return .{ .script = script, .found = 0 };

    var out: std.ArrayList(u8) = .empty;
    var pc: usize = 0;
    var pc2: usize = 0;
    var found: usize = 0;
    // Core's `do { … } while (script.GetOp(pc, opcode));` — the body runs
    // once before the walk is advanced, and the walk failing (end of script
    // OR an undecodable push) exits without re-running it.
    while (true) {
        try out.appendSlice(allocator, script[pc2..pc]);
        while (script.len - pc >= pattern.len and std.mem.eql(u8, script[pc..][0..pattern.len], pattern)) {
            pc += pattern.len;
            found += 1;
        }
        pc2 = pc;
        if (pc >= script.len) break;
        const instr = readInstruction(script, pc) catch break;
        pc = instr.next;
    }

    if (found == 0) return .{ .script = script, .found = 0 };
    try out.appendSlice(allocator, script[pc2..]);
    return .{ .script = try out.toOwnedSlice(allocator), .found = found };
}

/// The scriptCode a `CHECKSIG`-family opcode signs over: `script[from..]`
/// (everything from the last executed `OP_CODESEPARATOR` onward — `from`
/// is 0 if none executed yet), with two legacy-only transformations applied
/// in Bitcoin Core's order:
///
///  1. `FindAndDelete(scriptCode, CScript() << vchSig)` for EVERY signature
///     the opcode was given (`EvalChecksigPreTapscript` for CHECKSIG; the
///     `for (int k = 0; k < nSigsCount; k++)` loop, top-of-block first, for
///     CHECKMULTISIG). Under `const_scriptcode` a non-zero find count is a
///     hard `SCRIPT_ERR_SIG_FINDANDDELETE`.
///  2. `FindAndDelete(OP_CODESEPARATOR)` — literal `0xab` opcode bytes are
///     dropped (parsed opcode-by-opcode via `readInstruction`, so a `0xab`
///     *byte inside a push's data payload* is correctly left alone). Core
///     does this inside `CTransactionSignatureSerializer`, i.e. strictly
///     AFTER step 1, which is why the order here matters.
///
/// BIP143 §"No FindAndDelete" makes `witness_v0` skip BOTH steps: the
/// sub-script from `from` onward is used exactly as-is.
///
/// ## An undecodable scriptCode is NOT an error
///
/// Step 2's walk can run off the end of an instruction — `FindAndDelete`
/// copies the tail RAW once it has deleted something, so the scriptCode it
/// hands over need not be decodable, and `script[from..]` can end mid-push
/// while the CHECKSIG that asked for it sits earlier in the script. Core
/// does not reject that: `SerializeScriptCode`'s loop is
/// `while (scriptCode.GetOp(it, opcode))`, so a failing `GetOp` merely ENDS
/// the walk and the bytes it consumed are still written. Returning
/// `error.BadOpcode` here instead would abort a script at the CHECKSIG that
/// Core keeps evaluating — a different verdict class than Core's for the
/// same bytes, which is the one thing a consensus engine may never do.
///
/// **Known residual, and why no verdict can turn on it.** Core writes the
/// scriptCode into the sighash preimage as
/// `WriteCompactSize(scriptCode.size() - nCodeSeparators)` followed by only
/// the bytes the walk consumed. When the walk stops early with `k > 0` bytes
/// left over, that declared length is `k` larger than the payload — a length
/// prefix a plain `[]const u8` cannot express, and the serialization lives in
/// `bitcointx`, not here. The bytes returned below are Core's payload exactly;
/// only the prefix can differ, and only for `k > 0`. That cannot change a
/// verdict: `evalCore` decodes the whole script with the same
/// `readInstruction`, so a script whose scriptCode fails to decode fails to
/// decode itself, and the eval loop returns `error.BadOpcode` on reaching
/// those same bytes no matter what any CHECKSIG before them computed.
fn scriptCodeFor(
    allocator: Allocator,
    script: []const u8,
    from: usize,
    sig_version: SigVersion,
    flags: ScriptFlags,
    sigs: []const []const u8,
) EvalError![]const u8 {
    var sub = script[from..];
    if (sig_version == .witness_v0) return sub;

    for (sigs) |sig| {
        const pattern = try canonicalPush(allocator, sig);
        const r = try findAndDelete(allocator, sub, pattern);
        if (r.found > 0 and flags.const_scriptcode) return error.SigFindanddelete;
        sub = r.script;
    }

    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < sub.len) {
        const instr = readInstruction(sub, i) catch {
            // Core's walk is `while (scriptCode.GetOp(it, opcode))` — a
            // FAILING `GetOp` ends the loop, it is NOT an error. See
            // `undecodableStop` for what the failed `GetOp` still consumed
            // and why those bytes are part of the output.
            try out.appendSlice(allocator, sub[i..undecodableStop(sub, i)]);
            break;
        };
        if (instr.opcode != @backingInt(Opcode.OP_CODESEPARATOR)) {
            try out.appendSlice(allocator, sub[i..instr.next]);
        }
        i = instr.next;
    }
    return out.toOwnedSlice(allocator);
}

/// Where Bitcoin Core's `GetScriptOp` (`script/script.cpp`) leaves `pc` when
/// it FAILS to decode the instruction at `script[i..]`. `pc` is taken by
/// reference and is advanced past the opcode byte (`unsigned int opcode =
/// *pc++;`) and past any length prefix it managed to read BEFORE the check
/// that fails, so a failed `GetOp` is not a no-op on the iterator — and
/// `SerializeScriptCode`'s trailing `s.write(Span{&itBegin[0], it - itBegin})`
/// writes exactly up to that position. Only ever called for an in-range `i` at
/// which `readInstruction` returned `error.BadOpcode`, i.e. `script[i] <= 0x4e`
/// (the sole caller's loop condition is `i < sub.len`, so the other
/// `BadOpcode` source — `i` past the end — cannot arrive here).
fn undecodableStop(script: []const u8, i: usize) usize {
    const op = script[i];
    var pos = i + 1; // `*pc++` happens before any operand check
    if (op == 0x4c) {
        if (script.len - pos >= 1) pos += 1;
    } else if (op == 0x4d) {
        if (script.len - pos >= 2) pos += 2;
    } else if (op == 0x4e) {
        if (script.len - pos >= 4) pos += 4;
    }
    return pos;
}

/// The IF/NOTIF/ELSE/ENDIF nesting state, with an **O(1)** "are we executing?"
/// — Bitcoin Core's `ConditionStack`.
///
/// ⛔ It used to be a `std.ArrayList(bool)` scanned end to end on EVERY
/// instruction (`allExecuting`), which is O(depth) per opcode and therefore
/// quadratic in a script's own length. BIP342 removes both
/// `MAX_OPS_PER_SCRIPT` and `MAX_SCRIPT_SIZE` for a tapscript leaf, so the
/// depth is whatever the spender wrote: measured in ReleaseFast on a leaf of
/// `OP_1 OP_IF` repeated — 100 KB 0.91 s, 200 KB 3.68 s, 400 KB 14.5 s,
/// 800 KB 57.2 s, **1.6 MB 237 s of one core**, a clean ×4 per doubling.
/// Core validates the same leaf in linear time, because `all_true()` is one
/// comparison. The work is spent before any verdict, and the attacker writes
/// the leaf they are spending.
///
/// The trick is Core's: remember only how deep we are and where the FIRST
/// false lies. `no_false` is `m_first_false_pos == NO_FALSE` in Core.
/// Audit 2026-09-02; the shape was not in the drift window — it is as old as
/// the file, and the previous audit's B1 ("no accidental quadratic in the
/// dispatch itself") did not reach it.
const ConditionStack = struct {
    const no_false = std.math.maxInt(usize);

    size: usize = 0,
    /// Depth of the first `false` entry, or `no_false` when every entry is
    /// true (which includes the empty stack).
    first_false: usize = no_false,

    fn empty(c: ConditionStack) bool {
        return c.size == 0;
    }

    fn allTrue(c: ConditionStack) bool {
        return c.first_false == no_false;
    }

    fn push(c: *ConditionStack, value: bool) void {
        if (c.first_false == no_false and !value) c.first_false = c.size;
        c.size += 1;
    }

    /// Pops the top entry. The caller must have checked `!empty()`.
    fn pop(c: *ConditionStack) void {
        c.size -= 1;
        if (c.first_false == c.size) c.first_false = no_false;
    }

    /// Flips the top entry (OP_ELSE). The caller must have checked `!empty()`.
    fn toggleTop(c: *ConditionStack) void {
        const top = c.size - 1;
        if (c.first_false == no_false) {
            // Everything above and including the top was true: the top
            // becomes the first false.
            c.first_false = top;
        } else if (c.first_false == top) {
            // The top was the only false at or below it: it becomes true.
            c.first_false = no_false;
        } else {
            // A false lies deeper; flipping the top changes nothing about
            // where the first one is.
        }
    }
};

const State = struct {
    allocator: Allocator,
    stack: *Stack,
    altstack: *Stack,
    script: []const u8,
    last_codesep: usize = 0,
    op_count: usize = 0,
    /// BIP342 opcode position of the instruction currently executing (0 for
    /// the first). Only meaningful under `.tapscript`; drives `codesep_pos`.
    opcode_pos: u32 = 0,
    ctx: TxContext,
    sig_version: SigVersion,
    flags: ScriptFlags,
    /// Tapscript per-leaf execution data (`null` for `.base`/`.witness_v0`).
    exec_data: ?*ExecData = null,

    fn pushOwned(self: *State, data: []const u8) EvalError!void {
        const owned = try self.allocator.dupe(u8, data);
        try self.stack.append(self.allocator, owned);
    }

    fn pushExisting(self: *State, data: []const u8) EvalError!void {
        try self.stack.append(self.allocator, data);
    }

    fn pushBool(self: *State, v: bool) EvalError!void {
        try self.pushOwned(if (v) &[_]u8{1} else &[_]u8{});
    }

    fn pushNum(self: *State, v: i64) EvalError!void {
        var buf: [9]u8 = undefined;
        try self.pushOwned(number.encode(v, &buf));
    }

    /// Pops the top element and decodes it as a `CScriptNum` (4-byte
    /// bound). Non-minimal encoding or overflow both fold into
    /// `UnknownError` (module doc comment on `EvalError.UnknownError`).
    fn popNum(self: *State) EvalError!i64 {
        if (self.stack.items.len < 1) return error.InvalidStackOperation;
        const top = self.stack.pop().?;
        return number.decode(top, self.flags.minimaldata, number.default_max_num_size) catch error.UnknownError;
    }
};

fn checkSigForState(state: *State, sig: []const u8, pubkey: []const u8) EvalError!bool {
    // Core's `EvalChecksigPreTapscript` builds the scriptCode (dropping this
    // one signature) BEFORE `CheckSignatureEncoding`/`CheckPubKeyEncoding`,
    // so `SIG_FINDANDDELETE` takes precedence over any encoding error.
    const script_code = try scriptCodeFor(state.allocator, state.script, state.last_codesep, state.sig_version, state.flags, &.{sig});
    return sigcheck.checkEcdsaSig(state.allocator, sig, pubkey, script_code, state.ctx, state.sig_version, state.flags);
}

/// BIP342 `EvalChecksigTapscript`: the shared CHECKSIG/CHECKSIGVERIFY/
/// CHECKSIGADD signature-checking core for tapscript. Returns whether the
/// check succeeded (`fSuccess`); a hard `EvalError` for any condition BIP342
/// makes an immediate, unconditional script failure (empty pubkey; budget
/// exhaustion; a failing non-empty signature; a discouraged upgradeable
/// pubkey type). Charges the validation-weight budget for any non-empty
/// signature BEFORE the empty-pubkey check, exactly as Bitcoin Core does.
fn evalChecksigTapscript(state: *State, sig: []const u8, pubkey: []const u8) EvalError!bool {
    const exec = state.exec_data.?;
    const success = sig.len != 0;
    if (success) {
        exec.validation_weight -= tapscript.validation_weight_per_sigop;
        if (exec.validation_weight < 0) return error.TapscriptValidationWeight;
    }
    if (pubkey.len == 0) return error.Pubkeytype;
    if (pubkey.len == 32) {
        if (success) {
            try tapscript.checkSchnorrSig(state.allocator, sig, pubkey, state.ctx, exec);
        }
    } else {
        // Unknown public key type: signature validation is considered
        // successful (upgrade hook) unless policy discourages it.
        if (state.flags.discourage_upgradable_pubkeytype) return error.DiscourageUpgradablePubkeytype;
    }
    return success;
}

/// BIP342 `OP_SUCCESSx` pre-scan (Bitcoin Core `ExecuteWitnessScript`'s
/// first pass): walk the whole tapscript leaf opcode-by-opcode BEFORE any
/// execution. Returns `true` if an `OP_SUCCESSx` opcode appears anywhere
/// (even in an unexecuted branch, even before an otherwise-undecodable
/// tail). A decode failure encountered before any `OP_SUCCESSx` is a real
/// `error.BadOpcode` (matching Core, which would also fail to decode).
pub fn scanOpSuccess(script: []const u8) EvalError!bool {
    var i: usize = 0;
    while (i < script.len) {
        if (opcodes.isOpSuccess(script[i])) return true;
        const instr = try readInstruction(script, i);
        i = instr.next;
    }
    return false;
}

fn execOpcode(state: *State, opcode: u8, instr_next: usize) EvalError!void {
    const stack = state.stack;
    const altstack = state.altstack;
    const allocator = state.allocator;

    switch (opcode) {
        0x4f => try state.pushOwned(&[_]u8{0x81}), // OP_1NEGATE
        0x51...0x60 => try state.pushOwned(&[_]u8{opcode - 0x50}), // OP_1..OP_16

        @backingInt(Opcode.OP_NOP) => {},

        @backingInt(Opcode.OP_VERIFY) => {
            if (stack.items.len < 1) return error.InvalidStackOperation;
            const top = stack.pop().?;
            if (!number.castToBool(top)) return error.Verify;
        },
        @backingInt(Opcode.OP_RETURN) => return error.OpReturn,

        @backingInt(Opcode.OP_TOALTSTACK) => {
            if (stack.items.len < 1) return error.InvalidStackOperation;
            try altstack.append(allocator, stack.pop().?);
        },
        @backingInt(Opcode.OP_FROMALTSTACK) => {
            if (altstack.items.len < 1) return error.InvalidAltstackOperation;
            try stack.append(allocator, altstack.pop().?);
        },
        @backingInt(Opcode.OP_2DROP) => {
            if (stack.items.len < 2) return error.InvalidStackOperation;
            stack.shrinkRetainingCapacity(stack.items.len - 2);
        },
        @backingInt(Opcode.OP_2DUP) => {
            const n = stack.items.len;
            if (n < 2) return error.InvalidStackOperation;
            try state.pushExisting(stack.items[n - 2]);
            try state.pushExisting(stack.items[n - 1]);
        },
        @backingInt(Opcode.OP_3DUP) => {
            const n = stack.items.len;
            if (n < 3) return error.InvalidStackOperation;
            try state.pushExisting(stack.items[n - 3]);
            try state.pushExisting(stack.items[n - 2]);
            try state.pushExisting(stack.items[n - 1]);
        },
        @backingInt(Opcode.OP_2OVER) => {
            const n = stack.items.len;
            if (n < 4) return error.InvalidStackOperation;
            try state.pushExisting(stack.items[n - 4]);
            try state.pushExisting(stack.items[n - 3]);
        },
        @backingInt(Opcode.OP_2ROT) => {
            const n = stack.items.len;
            if (n < 6) return error.InvalidStackOperation;
            const a = stack.orderedRemove(n - 6);
            const b = stack.orderedRemove(n - 6);
            try state.pushExisting(a);
            try state.pushExisting(b);
        },
        @backingInt(Opcode.OP_2SWAP) => {
            const n = stack.items.len;
            if (n < 4) return error.InvalidStackOperation;
            const a = stack.items[n - 4];
            const b = stack.items[n - 3];
            const c = stack.items[n - 2];
            const d = stack.items[n - 1];
            stack.items[n - 4] = c;
            stack.items[n - 3] = d;
            stack.items[n - 2] = a;
            stack.items[n - 1] = b;
        },
        @backingInt(Opcode.OP_IFDUP) => {
            if (stack.items.len < 1) return error.InvalidStackOperation;
            const top = stack.items[stack.items.len - 1];
            if (number.castToBool(top)) try state.pushExisting(top);
        },
        @backingInt(Opcode.OP_DEPTH) => try state.pushNum(@intCast(stack.items.len)),
        @backingInt(Opcode.OP_DROP) => {
            if (stack.items.len < 1) return error.InvalidStackOperation;
            _ = stack.pop();
        },
        @backingInt(Opcode.OP_DUP) => {
            if (stack.items.len < 1) return error.InvalidStackOperation;
            try state.pushExisting(stack.items[stack.items.len - 1]);
        },
        @backingInt(Opcode.OP_NIP) => {
            if (stack.items.len < 2) return error.InvalidStackOperation;
            _ = stack.orderedRemove(stack.items.len - 2);
        },
        @backingInt(Opcode.OP_OVER) => {
            if (stack.items.len < 2) return error.InvalidStackOperation;
            try state.pushExisting(stack.items[stack.items.len - 2]);
        },
        @backingInt(Opcode.OP_PICK), @backingInt(Opcode.OP_ROLL) => {
            const n = try state.popNum();
            if (n < 0 or @as(u64, @intCast(n)) >= stack.items.len) return error.InvalidStackOperation;
            const idx = stack.items.len - 1 - @as(usize, @intCast(n));
            const v = stack.items[idx];
            if (opcode == @backingInt(Opcode.OP_ROLL)) {
                _ = stack.orderedRemove(idx);
            }
            try state.pushExisting(v);
        },
        @backingInt(Opcode.OP_ROT) => {
            if (stack.items.len < 3) return error.InvalidStackOperation;
            const v = stack.orderedRemove(stack.items.len - 3);
            try state.pushExisting(v);
        },
        @backingInt(Opcode.OP_SWAP) => {
            const n = stack.items.len;
            if (n < 2) return error.InvalidStackOperation;
            const tmp = stack.items[n - 2];
            stack.items[n - 2] = stack.items[n - 1];
            stack.items[n - 1] = tmp;
        },
        @backingInt(Opcode.OP_TUCK) => {
            const n = stack.items.len;
            if (n < 2) return error.InvalidStackOperation;
            try stack.insert(allocator, n - 2, stack.items[n - 1]);
        },

        @backingInt(Opcode.OP_SIZE) => {
            if (stack.items.len < 1) return error.InvalidStackOperation;
            try state.pushNum(@intCast(stack.items[stack.items.len - 1].len));
        },

        @backingInt(Opcode.OP_EQUAL), @backingInt(Opcode.OP_EQUALVERIFY) => {
            if (stack.items.len < 2) return error.InvalidStackOperation;
            const b = stack.pop().?;
            const a = stack.pop().?;
            const eq = std.mem.eql(u8, a, b);
            if (opcode == @backingInt(Opcode.OP_EQUALVERIFY)) {
                if (!eq) return error.Equalverify;
            } else {
                try state.pushBool(eq);
            }
        },

        @backingInt(Opcode.OP_1ADD) => try state.pushNum((try state.popNum()) + 1),
        @backingInt(Opcode.OP_1SUB) => try state.pushNum((try state.popNum()) - 1),
        @backingInt(Opcode.OP_NEGATE) => try state.pushNum(-(try state.popNum())),
        @backingInt(Opcode.OP_ABS) => {
            const a = try state.popNum();
            try state.pushNum(if (a < 0) -a else a);
        },
        @backingInt(Opcode.OP_NOT) => try state.pushBool((try state.popNum()) == 0),
        @backingInt(Opcode.OP_0NOTEQUAL) => try state.pushBool((try state.popNum()) != 0),
        @backingInt(Opcode.OP_ADD) => {
            const b = try state.popNum();
            const a = try state.popNum();
            try state.pushNum(a + b);
        },
        @backingInt(Opcode.OP_SUB) => {
            const b = try state.popNum();
            const a = try state.popNum();
            try state.pushNum(a - b);
        },
        @backingInt(Opcode.OP_BOOLAND) => {
            const b = try state.popNum();
            const a = try state.popNum();
            try state.pushBool(a != 0 and b != 0);
        },
        @backingInt(Opcode.OP_BOOLOR) => {
            const b = try state.popNum();
            const a = try state.popNum();
            try state.pushBool(a != 0 or b != 0);
        },
        @backingInt(Opcode.OP_NUMEQUAL), @backingInt(Opcode.OP_NUMEQUALVERIFY) => {
            const b = try state.popNum();
            const a = try state.popNum();
            if (opcode == @backingInt(Opcode.OP_NUMEQUALVERIFY)) {
                if (a != b) return error.Numequalverify;
            } else {
                try state.pushBool(a == b);
            }
        },
        @backingInt(Opcode.OP_NUMNOTEQUAL) => {
            const b = try state.popNum();
            const a = try state.popNum();
            try state.pushBool(a != b);
        },
        @backingInt(Opcode.OP_LESSTHAN) => {
            const b = try state.popNum();
            const a = try state.popNum();
            try state.pushBool(a < b);
        },
        @backingInt(Opcode.OP_GREATERTHAN) => {
            const b = try state.popNum();
            const a = try state.popNum();
            try state.pushBool(a > b);
        },
        @backingInt(Opcode.OP_LESSTHANOREQUAL) => {
            const b = try state.popNum();
            const a = try state.popNum();
            try state.pushBool(a <= b);
        },
        @backingInt(Opcode.OP_GREATERTHANOREQUAL) => {
            const b = try state.popNum();
            const a = try state.popNum();
            try state.pushBool(a >= b);
        },
        @backingInt(Opcode.OP_MIN) => {
            const b = try state.popNum();
            const a = try state.popNum();
            try state.pushNum(@min(a, b));
        },
        @backingInt(Opcode.OP_MAX) => {
            const b = try state.popNum();
            const a = try state.popNum();
            try state.pushNum(@max(a, b));
        },
        @backingInt(Opcode.OP_WITHIN) => {
            const max_v = try state.popNum();
            const min_v = try state.popNum();
            const x = try state.popNum();
            try state.pushBool(min_v <= x and x < max_v);
        },

        @backingInt(Opcode.OP_RIPEMD160) => {
            if (stack.items.len < 1) return error.InvalidStackOperation;
            const data = stack.pop().?;
            var out: [20]u8 = undefined;
            ripemd160.Ripemd160.hash(data, &out, .{});
            try state.pushOwned(&out);
        },
        @backingInt(Opcode.OP_SHA1) => {
            if (stack.items.len < 1) return error.InvalidStackOperation;
            const data = stack.pop().?;
            var out: [std.crypto.hash.Sha1.digest_length]u8 = undefined;
            std.crypto.hash.Sha1.hash(data, &out, .{});
            try state.pushOwned(&out);
        },
        @backingInt(Opcode.OP_SHA256) => {
            if (stack.items.len < 1) return error.InvalidStackOperation;
            const data = stack.pop().?;
            var out: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(data, &out, .{});
            try state.pushOwned(&out);
        },
        @backingInt(Opcode.OP_HASH160) => {
            if (stack.items.len < 1) return error.InvalidStackOperation;
            const data = stack.pop().?;
            var out: [20]u8 = undefined;
            ripemd160.hash160(data, &out);
            try state.pushOwned(&out);
        },
        @backingInt(Opcode.OP_HASH256) => {
            if (stack.items.len < 1) return error.InvalidStackOperation;
            const data = stack.pop().?;
            const out = bitcointx.hash256.sha256d(data);
            try state.pushOwned(&out);
        },
        @backingInt(Opcode.OP_CODESEPARATOR) => {
            state.last_codesep = instr_next;
            // BIP342: a tapscript signature commits to the opcode position of
            // the last executed OP_CODESEPARATOR.
            if (state.sig_version == .tapscript) state.exec_data.?.codesep_pos = state.opcode_pos;
        },

        @backingInt(Opcode.OP_CHECKSIG), @backingInt(Opcode.OP_CHECKSIGVERIFY) => {
            if (stack.items.len < 2) return error.InvalidStackOperation;
            const pubkey = stack.pop().?;
            const sig = stack.pop().?;
            const ok = if (state.sig_version == .tapscript)
                try evalChecksigTapscript(state, sig, pubkey)
            else blk: {
                const r = try checkSigForState(state, sig, pubkey);
                if (!r and state.flags.nullfail and sig.len != 0) return error.SigNullfail;
                break :blk r;
            };
            if (opcode == @backingInt(Opcode.OP_CHECKSIGVERIFY)) {
                if (!ok) return error.Checksigverify;
            } else {
                try state.pushBool(ok);
            }
        },

        @backingInt(Opcode.OP_CHECKSIGADD) => {
            // BIP342: tapscript-only. Pops pubkey (top), a CScriptNum n
            // (4-byte max), and a signature (third). Pushes n or n+1.
            if (state.sig_version != .tapscript) return error.BadOpcode;
            if (stack.items.len < 3) return error.InvalidStackOperation;
            const pubkey = stack.pop().?;
            const n = try state.popNum(); // reads/validates the CScriptNum n (4-byte bound) before the sig check
            const sig = stack.pop().?;
            const ok = try evalChecksigTapscript(state, sig, pubkey);
            try state.pushNum(n + @as(i64, if (ok) 1 else 0));
        },

        @backingInt(Opcode.OP_CHECKMULTISIG), @backingInt(Opcode.OP_CHECKMULTISIGVERIFY) => {
            // BIP342: OP_CHECKMULTISIG(VERIFY) are disabled in tapscript and
            // fail immediately when executed (ignored in an unexecuted branch
            // — this arm only runs when the branch is executing).
            if (state.sig_version == .tapscript) return error.DisabledOpcode;
            const n_keys_i = try state.popNum();
            if (n_keys_i < 0 or n_keys_i > limits.max_pubkeys_per_multisig) return error.PubkeyCount;
            const n_keys: usize = @intCast(n_keys_i);
            state.op_count += n_keys;
            if (state.op_count > limits.max_ops_per_script) return error.OpCount;
            if (stack.items.len < n_keys) return error.InvalidStackOperation;
            // Bitcoin Core walks keys (and, below, signatures) starting
            // from the TOP of their stack block -- i.e. the LAST-pushed
            // pubkey is tried first, not the first-pushed one
            // (`stacktop(-ikey)` with `ikey` initialized just past the
            // popped count, then incrementing toward the bottom). Reversed
            // from naive "push order" reading of the script.
            var pubkey_buf: [20][]const u8 = undefined;
            {
                var j: usize = 0;
                while (j < n_keys) : (j += 1) pubkey_buf[j] = stack.items[stack.items.len - 1 - j];
            }
            stack.shrinkRetainingCapacity(stack.items.len - n_keys);
            const pubkeys = pubkey_buf[0..n_keys];

            const n_sigs_i = try state.popNum();
            if (n_sigs_i < 0 or n_sigs_i > @as(i64, @intCast(n_keys))) return error.SigCount;
            const n_sigs: usize = @intCast(n_sigs_i);
            if (stack.items.len < n_sigs) return error.InvalidStackOperation;
            var sig_buf: [20][]const u8 = undefined;
            {
                var j: usize = 0;
                while (j < n_sigs) : (j += 1) sig_buf[j] = stack.items[stack.items.len - 1 - j];
            }
            stack.shrinkRetainingCapacity(stack.items.len - n_sigs);
            const sigs = sig_buf[0..n_sigs];

            // Bitcoin Core builds the scriptCode — and runs FindAndDelete for
            // every supplied signature, top-of-block first (`stacktop(-isig-k)`
            // for `k = 0..nSigsCount`, which is exactly `sigs`' order here) —
            // BEFORE it ever looks at the dummy element, which it pops in the
            // post-matching-loop stack cleanup. So `SIG_FINDANDDELETE` takes
            // precedence over both the missing-dummy `INVALID_STACK_OPERATION`
            // and `SIG_NULLDUMMY`.
            const script_code = try scriptCodeFor(allocator, state.script, state.last_codesep, state.sig_version, state.flags, sigs);

            // The dummy element's presence is NOT checked here, even though
            // it is the next thing conceptually on the stack: Core's
            // `OP_CHECKMULTISIG` runs the ENTIRE matching loop below and its
            // `SIG_NULLFAIL` cleanup check first, over the keys/sigs it
            // already extracted, and only discovers a missing dummy
            // afterward (`stack.size() < 1` right before the `SIG_NULLDUMMY`
            // check, in the real source). A script that is simultaneously
            // short the dummy element AND fails signature verification
            // therefore reports `SIG_NULLFAIL`, not `INVALID_STACK_OPERATION`
            // for the missing dummy — checking the dummy first (as this
            // module did until 2026-09-10) has it backwards (wave-2 audit
            // finding `bitcoinscript`, "CHECKMULTISIG with missing dummy" —
            // error-class ordering, not the pass/fail verdict: a genuinely
            // missing dummy is still rejected either way, just under a
            // different error once the matching loop also fails).

            // Direct translation of Bitcoin Core's matching loop
            // (`interpreter.cpp` `OP_CHECKMULTISIG`): `key_i`/`sig_i` index
            // into `pubkeys`/`sigs` (both top-to-bottom, see above);
            // `keys_remaining`/`sigs_remaining` are Core's `nKeysCount`/
            // `nSigsCount`, which both count DOWN each iteration (keys
            // always; sigs only on a match) -- encoding is checked for
            // EVERY attempted pair regardless of match outcome
            // (`checkEcdsaSig` raises a hard error for an encoding
            // violation, matching Core's unconditional
            // `CheckSignatureEncoding && CheckPubKeyEncoding` gate ahead of
            // the actual curve check). The bail check
            // (`sigs_remaining > keys_remaining => fail`) is evaluated
            // EVERY iteration, NOT only after a match -- otherwise a run of
            // all-non-matching attempts (e.g. every supplied "signature" is
            // empty) would walk `key_i` past `pubkeys.len` with no
            // terminating condition, since `sigs_remaining` would never
            // decrement on its own.
            var key_i: usize = 0;
            var sig_i: usize = 0;
            var keys_remaining = n_keys;
            var sigs_remaining = n_sigs;
            var success = true;
            while (success and sigs_remaining > 0) {
                if (key_i >= n_keys) return error.InvalidStackOperation; // unreachable given the bound below; defense in depth
                const ok = try sigcheck.checkEcdsaSig(allocator, sigs[sig_i], pubkeys[key_i], script_code, state.ctx, state.sig_version, state.flags);
                if (ok) {
                    sig_i += 1;
                    sigs_remaining -= 1;
                }
                key_i += 1;
                keys_remaining -= 1;
                if (sigs_remaining > keys_remaining) success = false;
            }

            if (!success and state.flags.nullfail) {
                for (sigs) |s| {
                    if (s.len != 0) return error.SigNullfail;
                }
            }

            // Only NOW does Core discover a missing dummy (`stack.size() <
            // 1` right before the `SIG_NULLDUMMY` check) — see the note
            // above `scriptCodeFor` on why this is checked here and not
            // before the matching loop.
            if (stack.items.len < 1) return error.InvalidStackOperation;
            const dummy = stack.pop().?;
            if (state.flags.nulldummy and dummy.len != 0) return error.SigNulldummy;

            if (opcode == @backingInt(Opcode.OP_CHECKMULTISIGVERIFY)) {
                if (!success) return error.Checkmultisigverify;
            } else {
                try state.pushBool(success);
            }
        },

        @backingInt(Opcode.OP_CHECKLOCKTIMEVERIFY) => {
            if (!state.flags.checklocktimeverify) {
                if (state.flags.discourage_upgradable_nops) return error.DiscourageUpgradableNops;
                return; // acts as OP_NOP2
            }
            if (stack.items.len < 1) return error.InvalidStackOperation;
            const top = stack.items[stack.items.len - 1];
            const locktime = number.decode(top, state.flags.minimaldata, number.locktime_max_num_size) catch return error.UnknownError;
            if (locktime < 0) return error.NegativeLocktime;
            const threshold: i64 = 500_000_000;
            const tx_locktime: i64 = @intCast(state.ctx.tx.locktime);
            const same_kind = (locktime < threshold) == (tx_locktime < threshold);
            if (!same_kind) return error.UnsatisfiedLocktime;
            if (locktime > tx_locktime) return error.UnsatisfiedLocktime;
            if (state.ctx.input_index >= state.ctx.tx.vin.len) return error.InputIndexOutOfRange;
            if (state.ctx.tx.vin[state.ctx.input_index].sequence == 0xffffffff) return error.UnsatisfiedLocktime;
        },

        @backingInt(Opcode.OP_CHECKSEQUENCEVERIFY) => {
            if (!state.flags.checksequenceverify) {
                if (state.flags.discourage_upgradable_nops) return error.DiscourageUpgradableNops;
                return; // acts as OP_NOP3
            }
            if (stack.items.len < 1) return error.InvalidStackOperation;
            const top = stack.items[stack.items.len - 1];
            const seq_num = number.decode(top, state.flags.minimaldata, number.locktime_max_num_size) catch return error.UnknownError;
            if (seq_num < 0) return error.NegativeLocktime;

            const disable_flag: i64 = 1 << 31;
            if ((seq_num & disable_flag) != 0) return; // relative-locktime disabled by the argument: success, no further checks

            if (state.ctx.tx.version < 2) return error.UnsatisfiedLocktime;
            if (state.ctx.input_index >= state.ctx.tx.vin.len) return error.InputIndexOutOfRange;
            const tx_seq: u32 = state.ctx.tx.vin[state.ctx.input_index].sequence;
            if ((tx_seq & (1 << 31)) != 0) return error.UnsatisfiedLocktime;

            const type_flag: i64 = 1 << 22;
            const mask: i64 = 0x0000ffff;
            const tx_seq_i64: i64 = @intCast(tx_seq);
            if ((seq_num & type_flag) != (tx_seq_i64 & type_flag)) return error.UnsatisfiedLocktime;
            if ((seq_num & mask) > (tx_seq_i64 & mask)) return error.UnsatisfiedLocktime;
        },

        @backingInt(Opcode.OP_NOP1),
        @backingInt(Opcode.OP_NOP4),
        @backingInt(Opcode.OP_NOP5),
        @backingInt(Opcode.OP_NOP6),
        @backingInt(Opcode.OP_NOP7),
        @backingInt(Opcode.OP_NOP8),
        @backingInt(Opcode.OP_NOP9),
        @backingInt(Opcode.OP_NOP10),
        => {
            if (state.flags.discourage_upgradable_nops) return error.DiscourageUpgradableNops;
        },

        else => return error.BadOpcode,
    }
}

/// Executes `script` against `stack` (persists across calls, per Bitcoin
/// Core's scriptSig→scriptPubKey→redeem/witness-script chaining — caller's
/// job) with a fresh altstack (never persists — module doc comment). This
/// is the legacy / segwit-v0 entry point; for a BIP342 tapscript leaf use
/// `evalTapscript`.
pub fn eval(
    allocator: Allocator,
    stack: *Stack,
    script: []const u8,
    ctx: TxContext,
    sig_version: SigVersion,
    flags: ScriptFlags,
) EvalError!void {
    if (sig_version == .tapscript) return error.WrongSigVersion; // use evalTapscript
    return evalCore(allocator, stack, script, ctx, sig_version, flags, null);
}

/// BIP342 tapscript leaf execution. `exec_data` carries the per-leaf
/// tapleaf hash + validation-weight budget + annex a tapscript signature
/// commits to (and is mutated in place: `codesep_pos` and
/// `validation_weight`). The caller (`verify.zig`) must run the
/// `scanOpSuccess` pre-scan and the initial-stack element/size checks
/// first, and enforce the "exactly one truthy element remains" postcondition
/// after — this function is only the leaf's opcode-execution loop.
pub fn evalTapscript(
    allocator: Allocator,
    stack: *Stack,
    script: []const u8,
    ctx: TxContext,
    flags: ScriptFlags,
    exec_data: *ExecData,
) EvalError!void {
    return evalCore(allocator, stack, script, ctx, .tapscript, flags, exec_data);
}

fn evalCore(
    allocator: Allocator,
    stack: *Stack,
    script: []const u8,
    ctx: TxContext,
    sig_version: SigVersion,
    flags: ScriptFlags,
    exec_data: ?*ExecData,
) EvalError!void {
    const is_tapscript = sig_version == .tapscript;
    // BIP342 removes the 10000-byte MAX_SCRIPT_SIZE limit for tapscript
    // leaves (resource use is bounded by the validation-weight budget
    // instead); it still applies to legacy/segwit-v0 scripts.
    if (!is_tapscript and script.len > limits.max_script_size) return error.ScriptSize;

    var altstack: Stack = .empty;
    var cond_stack: ConditionStack = .{};

    var state: State = .{
        .allocator = allocator,
        .stack = stack,
        .altstack = &altstack,
        .script = script,
        .ctx = ctx,
        .sig_version = sig_version,
        .flags = flags,
        .exec_data = exec_data,
    };

    var pc: usize = 0;
    var opcode_pos: u32 = 0;
    while (pc < script.len) : (opcode_pos +|= 1) {
        const instr = try readInstruction(script, pc);
        pc = instr.next;
        state.opcode_pos = opcode_pos;

        // Op-count is metered for every non-push opcode > OP_16 (this
        // includes IF/NOTIF/ELSE/ENDIF themselves), regardless of whether
        // the current branch is executing -- Bitcoin Core counts this
        // before ever consulting fExec, so a script can't hide unbounded
        // opcodes inside a never-taken branch. BIP342 removes this limit for
        // tapscript (the validation-weight budget bounds signature work
        // instead). Checked FIRST, ahead of the disabled-opcode and
        // reserved-conditional checks below: in the real source, EvalScript
        // increments and tests nOpCount immediately after reading the
        // opcode, before its CAT/SUBSTR-style disabled-opcode list and
        // before the opcode switch even run — and OP_VERIF/OP_VERNOTIF are
        // rejected by that switch's `default` case, i.e. after the op-count
        // check, not before it. A script that is simultaneously over budget
        // AND holds OP_VERIF/OP_VERNOTIF (or a CAT/SUBSTR-style disabled
        // opcode) at the tripping position therefore reports `OpCount`, not
        // `BadOpcode`/`DisabledOpcode` (wave-2 audit finding
        // `bitcoinscript`, "OP_VERIF before the op-count meter" —
        // error-class ordering, not the pass/fail verdict: both orders
        // reject the same script; checking the opcode class first, as this
        // module did until 2026-09-10, has it backwards).
        if (!is_tapscript and instr.data == null and instr.opcode > @backingInt(Opcode.OP_16)) {
            state.op_count += 1;
            if (state.op_count > limits.max_ops_per_script) return error.OpCount;
        }

        // In tapscript the legacy disabled-opcode set is instead the
        // OP_SUCCESSx set (already resolved to an unconditional success by
        // `scanOpSuccess` before execution begins), so the disabled check is
        // legacy/segwit-v0 only. OP_VERIF/OP_VERNOTIF stay unconditionally
        // invalid in every version.
        if (!is_tapscript and opcodes.isDisabled(instr.opcode)) return error.DisabledOpcode;
        if (opcodes.isReservedConditional(instr.opcode)) return error.BadOpcode;

        // `const_scriptcode` policy: OP_CODESEPARATOR is rejected in a
        // non-witness script EVEN IN AN UNEXECUTED BRANCH — Bitcoin Core
        // checks this above its opcode `switch`, i.e. before `fExec` is
        // consulted, so an unexecuted `IF OP_CODESEPARATOR ENDIF` is just as
        // fatal as an executed one (`tx_invalid.json` pins both).
        if (sig_version == .base and flags.const_scriptcode and
            instr.opcode == @backingInt(Opcode.OP_CODESEPARATOR)) return error.OpCodeseparator;

        const exec = cond_stack.allTrue();

        if (instr.data) |data| {
            if (data.len > limits.max_script_element_size) return error.PushSize;
            if (exec) {
                if (flags.minimaldata and !checkMinimalPush(instr.opcode, data)) return error.MinimalData;
                try state.pushOwned(data);
            }
        } else if (instr.opcode == @backingInt(Opcode.OP_IF) or instr.opcode == @backingInt(Opcode.OP_NOTIF)) {
            var value = false;
            if (exec) {
                // Core v31.1 (`interpreter.cpp`, `case OP_IF: case OP_NOTIF:`):
                // `if (stack.size() < 1) return set_error(serror,
                // SCRIPT_ERR_INVALID_STACK_OPERATION);` — v29.0 and earlier
                // spelled this one SCRIPT_ERR_UNBALANCED_CONDITIONAL. Both
                // fail the script; only the class differs.
                if (stack.items.len < 1) return error.InvalidStackOperation;
                const top = stack.items[stack.items.len - 1];
                // Bitcoin Core gates MINIMALIF on `sigversion ==
                // WITNESS_V0` + the flag for segwit-v0, and makes it
                // CONSENSUS (always on, flag-independent) for tapscript
                // (BIP342). It is never checked for legacy/base-context
                // IF/NOTIF (script_tests.json has vectors that rely on
                // exactly this: MINIMALIF set, a non-minimal boolean, base
                // context -- expected result is EVAL_FALSE, not MINIMALIF).
                if (is_tapscript or (flags.minimalif and sig_version == .witness_v0)) {
                    if (top.len > 1 or (top.len == 1 and top[0] != 1)) return error.MinimalIf;
                }
                value = number.castToBool(top);
                stack.shrinkRetainingCapacity(stack.items.len - 1);
            }
            const is_notif = instr.opcode == @backingInt(Opcode.OP_NOTIF);
            cond_stack.push(value != is_notif);
        } else if (instr.opcode == @backingInt(Opcode.OP_ELSE)) {
            if (cond_stack.empty()) return error.UnbalancedConditional;
            cond_stack.toggleTop();
        } else if (instr.opcode == @backingInt(Opcode.OP_ENDIF)) {
            if (cond_stack.empty()) return error.UnbalancedConditional;
            cond_stack.pop();
        } else if (exec) {
            try execOpcode(&state, instr.opcode, instr.next);
        }

        if (stack.items.len + altstack.items.len > limits.max_stack_size) return error.StackSize;
    }

    if (!cond_stack.empty()) return error.UnbalancedConditional;
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

fn dummyCtx() TxContext {
    return .{
        .tx = .{ .version = 1, .vin = &.{}, .vout = &.{}, .witness = &.{}, .locktime = 0, .has_witness = false },
        .input_index = 0,
        .spent_outputs = &.{},
    };
}

fn run(script: []const u8) EvalError!Stack {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var stack: Stack = .empty;
    try eval(arena.allocator(), &stack, script, dummyCtx(), .base, ScriptFlags.none);
    return stack;
}

test "OP_1 OP_2 OP_ADD OP_3 OP_EQUAL leaves true" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var stack: Stack = .empty;
    // 0x51 0x52 0x93 0x53 0x87
    try eval(arena.allocator(), &stack, &.{ 0x51, 0x52, 0x93, 0x53, 0x87 }, dummyCtx(), .base, ScriptFlags.none);
    try testing.expectEqual(@as(usize, 1), stack.items.len);
    try testing.expect(number.castToBool(stack.items[0]));
}

// ── wave-2 audit finding `bitcoinscript`: two error-class orderings that
// diverged from Bitcoin Core (recorded 2026-09-02, fixed 2026-09-10 once a
// verified copy of `interpreter.cpp` was available to settle the real
// order -- both orders already rejected the same scripts; only which
// error fires changed) ──────────────────────────────────────────────────

test "OP_VERIF at the op-count boundary reports OpCount, not BadOpcode (Core checks nOpCount first)" {
    // 201 OP_NOPs raise op_count to exactly the limit without tripping it
    // (limits.max_ops_per_script); the 202nd opcode is OP_VERIF, which is
    // > OP_16 and therefore ALSO metered. Core's EvalScript increments and
    // tests nOpCount immediately after reading each opcode, before its
    // opcode switch (whose `default` case is what rejects OP_VERIF) ever
    // runs -- so a script over budget AT an OP_VERIF position reports
    // OP_COUNT. Before 2026-09-10 this module checked the opcode class
    // first and always reported BadOpcode here, regardless of op_count.
    const script = (@as([limits.max_ops_per_script]u8, @splat(0x61))) ++ [_]u8{0x65};
    try testing.expectError(error.OpCount, run(&script));
}

test "OP_VERIF well under the op-count budget still reports BadOpcode (positive control)" {
    // Same opcode, nowhere near the limit: the reorder above must not
    // change the ordinary case, only the boundary one.
    try testing.expectError(error.BadOpcode, run(&.{0x65}));
}

test "CHECKMULTISIG with a missing dummy reports SigNullfail once signatures also fail, not InvalidStackOperation (Core checks the dummy last)" {
    // <9-byte garbage "sig" + SIGHASH_ALL> <M=1> <1-byte "pubkey"> <N=1>
    // CHECKMULTISIG, with NO dummy element underneath. strictenc/dersig
    // are off, so the garbage signature reaches `parseDerLoose`, fails to
    // parse, and the matching loop's lone attempt comes back false: with
    // `nullfail` set that reports SIG_NULLFAIL. Core runs that entire
    // matching loop and its NULLFAIL cleanup check BEFORE it ever looks at
    // whether a dummy element is even there, so SIG_NULLFAIL is what a
    // real node reports here. Before 2026-09-10 this module checked for
    // the dummy first and reported InvalidStackOperation instead, without
    // ever running the matching loop.
    const script = [_]u8{
        0x09, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x01, // push 9-byte garbage "sig"
        0x51, // OP_1: nSigsCount = 1
        0x01, 0xCC, // push 1-byte "pubkey"
        0x51, // OP_1: nKeysCount = 1
        0xae, // OP_CHECKMULTISIG
    };
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var stack: Stack = .empty;
    try testing.expectError(error.SigNullfail, eval(arena.allocator(), &stack, &script, dummyCtx(), .base, .{ .nullfail = true }));
}

test "CHECKMULTISIG 0-of-0 with the dummy missing still reports InvalidStackOperation (positive control)" {
    // <M=0> <N=0> CHECKMULTISIG, no dummy, no sigs, no pubkeys: the
    // matching loop never runs (nSigsCount = 0) so NULLFAIL can never
    // fire, leaving the moved-later missing-dummy check as the only thing
    // that can still reject this script -- proving the reorder only
    // delayed that check, it did not disable it.
    try testing.expectError(error.InvalidStackOperation, run(&.{ 0x00, 0x00, 0xae }));
}

// ── scriptCode over an undecodable tail ──────────────────────────────────
//
// Bitcoin Core `CTransactionSignatureSerializer::SerializeScriptCode`
// (`script/interpreter.cpp`, v29.0 lines 1268-1287) walks the scriptCode with
// `while (scriptCode.GetOp(it, opcode))` and writes the final chunk as
// `Span{&itBegin[0], size_t(it - itBegin)}`. `GetScriptOp`
// (`script/script.cpp`:306) takes `pc` BY REFERENCE and does `*pc++` plus any
// readable length prefix before the check that fails, so the failing
// instruction's header is inside `it` and therefore inside the output. A
// failing `GetOp` ends the walk; it is never an error.
//
// The three tails below are Bitcoin Core's own bytes: `script_tests.json`
// carries them as the rows "PUSHDATA1/2/4 with not enough bytes"
// (`0x4c01`, `0x4d0200ff`, `0x4e03000000ffff`) -- the only 3 scripts in that
// 1207-row corpus whose `GetOp` walk fails, and none of them reaches a
// CHECKSIG, which is why the corpus never builds a scriptCode from one.
const UndecodableCase = struct { script: []const u8, expect: []const u8, note: []const u8 };

const undecodable_cases = [_]UndecodableCase{
    .{
        .script = &.{ 0xac, 0x4c, 0x01 },
        .expect = &.{ 0xac, 0x4c, 0x01 },
        .note = "PUSHDATA1 with not enough bytes: the size byte IS read (pc++), so it lands in the output",
    },
    .{
        .script = &.{ 0xac, 0x4d, 0x02, 0x00, 0xff },
        .expect = &.{ 0xac, 0x4d, 0x02, 0x00 },
        .note = "PUSHDATA2 with not enough bytes: 2-byte prefix read, the 1 payload byte is NOT",
    },
    .{
        .script = &.{ 0xac, 0x4e, 0x03, 0x00, 0x00, 0x00, 0xff, 0xff },
        .expect = &.{ 0xac, 0x4e, 0x03, 0x00, 0x00, 0x00 },
        .note = "PUSHDATA4 with not enough bytes: 4-byte prefix read, the 2 payload bytes are NOT",
    },
    .{
        .script = &.{ 0xac, 0x4d, 0x02 },
        .expect = &.{ 0xac, 0x4d },
        .note = "the OTHER GetScriptOp failure branch: `if (end - pc < 2) return false;` leaves pc right after the opcode byte",
    },
    .{
        .script = &.{ 0xab, 0xac, 0x4c },
        .expect = &.{ 0xac, 0x4c },
        .note = "OP_CODESEPARATOR is still dropped from the chunk that precedes the undecodable tail",
    },
    .{
        .script = &.{ 0x4b, 0x00, 0x00, 0x00 },
        .expect = &.{0x4b},
        .note = "audit reproducer shape: a bare 0x4b push with fewer than 75 bytes behind it",
    },
    .{
        .script = &.{ 0xac, 0x4d, 0x02, 0x00 },
        .expect = &.{ 0xac, 0x4d, 0x02, 0x00 },
        .note = "PUSHDATA2 with EXACTLY the 2 prefix bytes left (payload missing): the prefix is read, so it is in the output",
    },
    .{
        .script = &.{ 0xac, 0x4e, 0x05, 0x00, 0x00, 0x00 },
        .expect = &.{ 0xac, 0x4e, 0x05, 0x00, 0x00, 0x00 },
        .note = "PUSHDATA4 with EXACTLY the 4 prefix bytes left (payload missing)",
    },
};

test "scriptCode: an undecodable tail ends Core's walk, it does not abort the CHECKSIG" {
    for (undecodable_cases) |c| {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const got = scriptCodeFor(arena.allocator(), c.script, 0, .base, ScriptFlags.none, &.{}) catch |e| {
            std.debug.print("\nscriptCodeFor returned error.{s} for {x} ({s})\n", .{ @errorName(e), c.script, c.note });
            return error.ScriptCodeAborted;
        };
        testing.expectEqualSlices(u8, c.expect, got) catch |e| {
            std.debug.print("\ncase: {s}\n", .{c.note});
            return e;
        };
    }
}

test "scriptCode: a decodable script is unaffected by the undecodable-tail path" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    // OP_CODESEPARATOR stripped, everything else verbatim -- the ordinary case
    // must not start swallowing bytes.
    const got = try scriptCodeFor(arena.allocator(), &.{ 0x51, 0xab, 0x02, 0xab, 0xff, 0xac }, 0, .base, ScriptFlags.none, &.{});
    try testing.expectEqualSlices(u8, &.{ 0x51, 0x02, 0xab, 0xff, 0xac }, got);
}

test "readInstruction refuses a cursor past the end instead of reading past it" {
    // `readInstruction` is public API and `i` is the caller's index. Bitcoin
    // Core's `GetScriptOp` opens with `if (pc >= end) return false;`, so an
    // out-of-range cursor is a failed decode. Unguarded, `script[i]` read out
    // of bounds and `i + 1` overflowed at `maxInt(usize)`. No in-repo caller
    // reaches it (`isExactPush` pre-checks the empty case), so this is a
    // public-API landmine, not a wire-reachable one.
    try testing.expectError(error.BadOpcode, readInstruction(&.{}, 0));
    try testing.expectError(error.BadOpcode, readInstruction(&.{0x51}, 1));
    try testing.expectError(error.BadOpcode, readInstruction(&.{ 0x51, 0x52 }, 9));
    try testing.expectError(error.BadOpcode, readInstruction(&.{0x51}, std.math.maxInt(usize)));
    // The in-range case still decodes, so the guard is a bound and not a stub.
    const ok = try readInstruction(&.{ 0x51, 0x52 }, 1);
    try testing.expectEqual(@as(u8, 0x52), ok.opcode);
    try testing.expectEqual(@as(usize, 2), ok.next);
}

test "readInstruction's push bounds are subtractions, not sums that can wrap" {
    // OP_PUSHDATA4 with a length of 0xFFFFFFFF: `pos + len > script.len` adds
    // an attacker-supplied u32 to `pos`. It cannot wrap on this repo's 64-bit
    // targets, but the guard is now `script.len - pos < len`, which cannot
    // wrap on any target width. Same for the length-prefix reads.
    try testing.expectError(error.BadOpcode, readInstruction(&.{ 0x4e, 0xFF, 0xFF, 0xFF, 0xFF }, 0));
    try testing.expectError(error.BadOpcode, readInstruction(&.{ 0x4e, 0xFF, 0xFF }, 0)); // prefix truncated
    try testing.expectError(error.BadOpcode, readInstruction(&.{ 0x4d, 0x00 }, 0));
    try testing.expectError(error.BadOpcode, readInstruction(&.{0x4c}, 0));
    // A well-formed PUSHDATA4 of one byte still decodes.
    const ok = try readInstruction(&.{ 0x4e, 0x01, 0x00, 0x00, 0x00, 0xAB }, 0);
    try testing.expectEqualSlices(u8, &.{0xAB}, ok.data.?);
}

test "unbalanced OP_IF (no ENDIF) is rejected" {
    try testing.expectError(error.UnbalancedConditional, run(&.{ 0x51, 0x63 })); // OP_1 OP_IF
}

test "OP_ELSE/OP_ENDIF with empty condition stack are rejected" {
    try testing.expectError(error.UnbalancedConditional, run(&.{0x67})); // bare OP_ELSE
    try testing.expectError(error.UnbalancedConditional, run(&.{0x68})); // bare OP_ENDIF
}

test "disabled opcode fails even inside a never-taken IF branch" {
    // OP_0 OP_IF OP_CAT OP_ENDIF -- branch never executes, but OP_CAT still fails.
    try testing.expectError(error.DisabledOpcode, run(&.{ 0x00, 0x63, 0x7e, 0x68 }));
}

test "DoS: script exceeding MAX_SCRIPT_SIZE is rejected before any execution" {
    var big: [limits.max_script_size + 1]u8 = undefined;
    @memset(&big, 0x61); // OP_NOP repeated
    try testing.expectError(error.ScriptSize, run(&big));
}

test "DoS: op-count over the limit is rejected" {
    var script: [limits.max_ops_per_script + 2]u8 = undefined;
    @memset(&script, 0x61); // OP_NOP
    try testing.expectError(error.OpCount, run(&script));
}

test "DoS: oversized single push (> MAX_SCRIPT_ELEMENT_SIZE) is rejected" {
    var script: [3 + limits.max_script_element_size + 1]u8 = undefined;
    script[0] = 0x4d; // OP_PUSHDATA2
    std.mem.writeInt(u16, script[1..3], @intCast(limits.max_script_element_size + 1), .little);
    @memset(script[3..], 0xab);
    try testing.expectError(error.PushSize, run(&script));
}

test "DoS: stack-size limit is enforced (many small pushes)" {
    const allocator = testing.allocator;
    var script: std.ArrayList(u8) = .empty;
    defer script.deinit(allocator);
    var i: usize = 0;
    while (i < limits.max_stack_size + 5) : (i += 1) try script.append(allocator, 0x51); // OP_1
    try testing.expectError(error.StackSize, run(script.items));
}

test "MINIMALDATA: violation errors when flag set, succeeds when not" {
    const script = [_]u8{ 0x4c, 0x01, 0x01 }; // PUSHDATA1 <0x01>
    var arena1 = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena1.deinit();
    var stack1: Stack = .empty;
    try testing.expectError(error.MinimalData, eval(arena1.allocator(), &stack1, &script, dummyCtx(), .base, .{ .minimaldata = true }));

    var arena2 = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena2.deinit();
    var stack2: Stack = .empty;
    try eval(arena2.allocator(), &stack2, &script, dummyCtx(), .base, ScriptFlags.none);
    try testing.expectEqual(@as(usize, 1), stack2.items.len);
}

test "OP_CHECKLOCKTIMEVERIFY without the flag is a plain NOP" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var stack: Stack = .empty;
    // push a CLTV arg then execute OP_CHECKLOCKTIMEVERIFY without the flag enabled.
    try eval(arena.allocator(), &stack, &.{ 0x01, 0x05, 0xb1 }, dummyCtx(), .base, ScriptFlags.none);
    try testing.expectEqual(@as(usize, 1), stack.items.len); // arg still on stack, untouched
}

// BIP65's own text is explicit that this is `<=`, not `<`: "the top item on
// the stack MUST be less than or equal to the nLockTime field in the
// transaction". None of `script_tests_vectors.zig`'s CHECKLOCKTIMEVERIFY
// entries exercise the numeric comparison at all (both the crediting and
// spending transactions in that harness always have `locktime == 0`), so
// this test is the module's own statement of the boundary. It is no longer
// the ONLY one: `tx_locktime_test.zig` runs the 38 + 30 BIP65/BIP112 rows of
// Core's `tx_valid.json`/`tx_invalid.json`, real transactions with real
// nonzero locktimes, which is the external oracle this test alone could not
// be (a consistent mutation of both the comparison and this test passes).
test "OP_CHECKLOCKTIMEVERIFY: locktime <= tx.locktime passes, > fails (BIP65 boundary)" {
    const flags: ScriptFlags = .{ .checklocktimeverify = true };

    const ctxWithLocktime = struct {
        fn f(locktime: u32) TxContext {
            return .{
                .tx = .{
                    .version = 2,
                    .vin = @constCast(&[_]bitcointx.TxIn{.{
                        .prevout = .{ .txid = @as([32]u8, @splat(0)), .vout = 0 },
                        .script_sig = &.{},
                        .sequence = 0, // not 0xffffffff: CLTV's final-input check must not fire here
                    }}),
                    .vout = &.{},
                    .witness = &.{},
                    .locktime = locktime,
                    .has_witness = false,
                },
                .input_index = 0,
                .spent_outputs = &.{},
            };
        }
    }.f;

    const cltvScript = struct {
        fn f(arg: u8) [3]u8 {
            return .{ 0x01, arg, 0xb1 }; // push 1-byte CScriptNum <arg>, OP_CHECKLOCKTIMEVERIFY
        }
    }.f;

    // Argument strictly less than tx.locktime: passes.
    {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        var stack: Stack = .empty;
        const script = cltvScript(5);
        try eval(arena.allocator(), &stack, &script, ctxWithLocktime(6), .base, flags);
        try testing.expectEqual(@as(usize, 1), stack.items.len);
    }
    // Argument exactly equal to tx.locktime: BIP65 says this passes too —
    // the boundary a `>` vs `>=` mutation of the comparison flips.
    {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        var stack: Stack = .empty;
        const script = cltvScript(6);
        try eval(arena.allocator(), &stack, &script, ctxWithLocktime(6), .base, flags);
        try testing.expectEqual(@as(usize, 1), stack.items.len);
    }
    // Argument strictly greater than tx.locktime: fails.
    {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        var stack: Stack = .empty;
        const script = cltvScript(7);
        try testing.expectError(
            error.UnsatisfiedLocktime,
            eval(arena.allocator(), &stack, &script, ctxWithLocktime(6), .base, flags),
        );
    }
}

test "ConditionStack agrees with the naive scan it replaced, over a random op sequence" {
    // The O(1) form is only worth having if it answers the same question. A
    // differential against the exact code that was here before -- a `bool`
    // list scanned end to end -- over a pseudo-random walk of the four
    // operations, checked after EVERY step.
    var naive: std.ArrayList(bool) = .empty;
    defer naive.deinit(testing.allocator);
    var fast: ConditionStack = .{};

    var seed: u64 = 0x9E37_79B9_7F4A_7C15;
    var i: usize = 0;
    while (i < 20_000) : (i += 1) {
        seed = seed *% 6364136223846793005 +% 1442695040888963407;
        const roll = (seed >> 33) % 10;
        if (roll < 5 or naive.items.len == 0) {
            const v = (seed >> 17) & 1 == 0;
            try naive.append(testing.allocator, v);
            fast.push(v);
        } else if (roll < 8) {
            const last = naive.items.len - 1;
            naive.items[last] = !naive.items[last];
            fast.toggleTop();
        } else {
            _ = naive.pop();
            fast.pop();
        }

        var all = true;
        for (naive.items) |v| {
            if (!v) {
                all = false;
                break;
            }
        }
        try testing.expectEqual(all, fast.allTrue());
        try testing.expectEqual(naive.items.len == 0, fast.empty());
    }
}

test "a deeply nested tapscript leaf is linear, not quadratic, in its own length" {
    // ⛔ HIGH regression (audit 2026-09-02). `allExecuting` scanned the whole
    // condition stack on EVERY instruction, and BIP342 removes both
    // MAX_OPS_PER_SCRIPT and MAX_SCRIPT_SIZE for a leaf -- so the depth is
    // whatever the spender wrote. Measured before the fix, ReleaseFast,
    // `OP_1 OP_IF` repeated: 100 KB 0.91 s, 200 KB 3.68 s, 400 KB 14.5 s,
    // 800 KB 57.2 s, 1.6 MB 237 s of one core, a clean x4 per doubling. Core
    // is linear here because `ConditionStack::all_true()` is one comparison.
    //
    // The assertion is a wall-clock CEILING with three orders of magnitude of
    // headroom, not a benchmark: 200 000 nesting levels took ~34 s in Debug
    // on the old code and is milliseconds on the new one. A ceiling that
    // loose does not care what else the machine is doing; it only fails if
    // the quadratic comes back.
    const levels = 200_000;
    var script: std.ArrayList(u8) = .empty;
    defer script.deinit(testing.allocator);
    try script.ensureTotalCapacity(testing.allocator, levels * 2 + levels);
    var i: usize = 0;
    while (i < levels) : (i += 1) {
        script.appendAssumeCapacity(@backingInt(Opcode.OP_1));
        script.appendAssumeCapacity(@backingInt(Opcode.OP_IF));
    }
    i = 0;
    while (i < levels) : (i += 1) script.appendAssumeCapacity(@backingInt(Opcode.OP_ENDIF));

    var exec_data: ExecData = .{
        .tapleaf_hash = @as([32]u8, @splat(0)),
        .validation_weight = std.math.maxInt(i64),
    };
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var stack: Stack = .empty;

    const started = monotonicMs();
    try evalTapscript(arena.allocator(), &stack, script.items, dummyCtx(), ScriptFlags.none, &exec_data);
    const elapsed_ms = monotonicMs() - started;
    if (elapsed_ms > 5_000) {
        std.debug.print("\ncondition-stack walk took {d} ms for {d} levels — the quadratic is back\n", .{ elapsed_ms, levels });
        return error.ConditionStackNotLinear;
    }
}

fn monotonicMs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / 1_000_000;
}

// ── whole-module mutation audit 2026-11-17: gaps found by the schemata run ──

fn expectMinimal(opcode: u8, data: []const u8, want: bool) !void {
    try testing.expectEqual(want, checkMinimalPush(opcode, data));
}

test "checkMinimalPush: the shortest-push rule at every length boundary" {
    const big = try testing.allocator.alloc(u8, 65536);
    defer testing.allocator.free(big);
    @memset(big, 0xaa);
    // one byte: 17 is NOT a small-int (OP_1..OP_16 stop at 16), -1 has OP_1NEGATE
    try expectMinimal(0x01, &.{0x11}, true);
    try expectMinimal(0x01, &.{0x10}, false);
    try expectMinimal(0x01, &.{0x81}, false);
    try expectMinimal(0x4e, &.{0x81}, false); // no push opcode is the OP_1NEGATE form
    try expectMinimal(0x01, &.{0x00}, true); // 0x00 as DATA is a 1-byte push, not OP_0
    // a longer push that merely STARTS with 0x81 is an ordinary direct push
    try expectMinimal(0x02, &.{ 0x81, 0xff }, true);
    // empty data: OP_0 only
    try expectMinimal(0x00, &.{}, true);
    try expectMinimal(0x01, &.{}, false);
    // direct pushes up to 75, PUSHDATA1 up to 255, PUSHDATA2 up to 65535
    try expectMinimal(0x4b, big[0..75], true);
    try expectMinimal(0x4c, big[0..75], false);
    try expectMinimal(0x4c, big[0..76], true);
    try expectMinimal(0x4d, big[0..76], false);
    try expectMinimal(0x4c, big[0..255], true);
    try expectMinimal(0x4d, big[0..255], false);
    try expectMinimal(0x4d, big[0..256], true);
    try expectMinimal(0x4c, big[0..256], false);
    try expectMinimal(0x4d, big[0..65535], true);
    try expectMinimal(0x4e, big[0..65535], false);
    try expectMinimal(0x4e, big[0..65536], true);
    try expectMinimal(0x4d, big[0..65536], false);
}

test "canonicalPush: Core's CScript << data, at every length boundary" {
    const a = testing.allocator;
    const big = try a.alloc(u8, 65536);
    defer a.free(big);
    @memset(big, 0x5c);
    const Case = struct { len: usize, prefix: []const u8 };
    const cases = [_]Case{
        .{ .len = 1, .prefix = &.{0x01} },
        .{ .len = 75, .prefix = &.{0x4b} },
        .{ .len = 76, .prefix = &.{ 0x4c, 0x4c } },
        .{ .len = 255, .prefix = &.{ 0x4c, 0xff } },
        .{ .len = 256, .prefix = &.{ 0x4d, 0x00, 0x01 } },
        .{ .len = 65535, .prefix = &.{ 0x4d, 0xff, 0xff } },
        .{ .len = 65536, .prefix = &.{ 0x4e, 0x00, 0x00, 0x01, 0x00 } },
    };
    for (cases) |c| {
        const got = try canonicalPush(a, big[0..c.len]);
        defer a.free(got);
        try testing.expectEqual(c.prefix.len + c.len, got.len);
        try testing.expectEqualSlices(u8, c.prefix, got[0..c.prefix.len]);
        try testing.expectEqualSlices(u8, big[0..c.len], got[c.prefix.len..]);
    }
}

test "scriptCodeFor: a signature is removed only as its canonical push (all four push shapes)" {
    const a = testing.allocator;
    const big = try a.alloc(u8, 300);
    defer a.free(big);
    @memset(big, 0x33);
    for ([_]usize{ 10, 75, 76, 255, 256, 300 }) |n| {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const push = try canonicalPush(arena.allocator(), big[0..n]);
        const script = try std.mem.concat(arena.allocator(), u8, &.{ &[_]u8{0x51}, push, &[_]u8{0xac} });
        const got = try scriptCodeFor(arena.allocator(), script, 0, .base, ScriptFlags.none, &.{big[0..n]});
        try testing.expectEqualSlices(u8, &.{ 0x51, 0xac }, got);
    }
}

test "findAndDelete: with nothing found the very same script slice comes back" {
    const script = [_]u8{ 0x51, 0x52, 0x53 };
    var arena = std.heap.ArenaAllocator.init(testing.allocator); // findAndDelete is arena-style
    defer arena.deinit();
    const r = try findAndDelete(arena.allocator(), &script, &.{0x99});
    try testing.expectEqual(@as(usize, 0), r.found);
    try testing.expect(r.script.ptr == (&script).ptr);
    try testing.expectEqual(script.len, r.script.len);
}

test "readInstruction: a PUSHDATA whose prefix is the last thing in the script decodes as an empty push" {
    const a = try readInstruction(&.{ 0x4d, 0x00, 0x00 }, 0);
    try testing.expectEqual(@as(usize, 0), a.data.?.len);
    try testing.expectEqual(@as(usize, 3), a.next);
    const b = try readInstruction(&.{ 0x4e, 0x00, 0x00, 0x00, 0x00 }, 0);
    try testing.expectEqual(@as(usize, 0), b.data.?.len);
    try testing.expectEqual(@as(usize, 5), b.next);
    // PUSHDATA4 with a 3-byte prefix: 3 bytes are left, 4 are needed
    try testing.expectError(error.BadOpcode, readInstruction(&.{ 0x4e, 0x00, 0x00, 0x00 }, 0));
    try testing.expectError(error.BadOpcode, readInstruction(&.{ 0x4d, 0x00 }, 0));
}

test "scanOpSuccess: an undecodable tail before any OP_SUCCESSx is a hard error" {
    try testing.expectError(error.BadOpcode, scanOpSuccess(&.{0x4c}));
    try testing.expectEqual(true, try scanOpSuccess(&.{ 0x51, 0x50 }));
    try testing.expectEqual(false, try scanOpSuccess(&.{ 0x51, 0x61 }));
}

fn tapRun(script: []const u8, initial: []const []const u8, weight: i64, flags: ScriptFlags, exec: *ExecData) EvalError!void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var stack: Stack = .empty;
    for (initial) |e| try stack.append(arena.allocator(), e);
    exec.* = .{ .tapleaf_hash = @as([32]u8, @splat(0)), .validation_weight = weight };
    return evalTapscript(arena.allocator(), &stack, script, dummyCtx(), flags, exec);
}

const pk33_check = [_]u8{0x21} ++ @as([33]u8, @splat(0x02));

test "evalTapscript: validation-weight budget lands exactly on zero, one less fails" {
    var ex: ExecData = undefined;
    const script = pk33_check ++ [_]u8{0xac};
    try tapRun(&script, &.{"\x01"}, 50, .{}, &ex);
    try testing.expectError(error.TapscriptValidationWeight, tapRun(&script, &.{"\x01"}, 49, .{}, &ex));
    // an empty signature is never charged
    try tapRun(&script, &.{""}, 0, .{}, &ex);
}

test "evalTapscript: public key typing (empty is fatal, 33 bytes is an upgrade hook, policy discourages it)" {
    var ex: ExecData = undefined;
    try testing.expectError(error.Pubkeytype, tapRun(&.{ 0x00, 0xac }, &.{"\x01"}, 100, .{}, &ex));
    try testing.expectError(error.Pubkeytype, tapRun(&.{ 0x00, 0xac }, &.{""}, 100, .{}, &ex));
    const script = pk33_check ++ [_]u8{0xac};
    try tapRun(&script, &.{"\x01"}, 100, .{}, &ex); // 33-byte key: unknown type, signature "valid"
    try testing.expectError(error.DiscourageUpgradablePubkeytype, tapRun(&script, &.{"\x01"}, 100, .{ .discourage_upgradable_pubkeytype = true }, &ex));
    try testing.expectError(error.DiscourageUpgradablePubkeytype, tapRun(&script, &.{""}, 100, .{ .discourage_upgradable_pubkeytype = true }, &ex));
}

test "evalTapscript: codesep_pos records the OPCODE position of the last executed OP_CODESEPARATOR" {
    var ex: ExecData = undefined;
    // OP_1 OP_DROP OP_CODESEPARATOR OP_1 -> position 2
    try tapRun(&.{ 0x51, 0x75, 0xab, 0x51 }, &.{}, 0, .{}, &ex);
    try testing.expectEqual(@as(u32, 2), ex.codesep_pos);
    // an unexecuted OP_CODESEPARATOR leaves it untouched
    try tapRun(&.{ 0x00, 0x63, 0xab, 0x68, 0x51 }, &.{}, 0, .{}, &ex);
    try testing.expectEqual(@as(u32, 0xffffffff), ex.codesep_pos);
    // pushes count as opcode positions too: <1 byte> OP_CODESEPARATOR -> 1
    try tapRun(&.{ 0x01, 0x07, 0xab, 0x51 }, &.{}, 0, .{}, &ex);
    try testing.expectEqual(@as(u32, 1), ex.codesep_pos);
}

test "evalTapscript: CHECKMULTISIG is disabled, CHECKSIGADD needs three elements, MINIMALIF is mandatory" {
    var ex: ExecData = undefined;
    try testing.expectError(error.DisabledOpcode, tapRun(&.{ 0x00, 0x00, 0x00, 0xae }, &.{}, 0, .{}, &ex));
    // unexecuted CHECKMULTISIG is fine
    try tapRun(&.{ 0x00, 0x63, 0xae, 0x68, 0x51 }, &.{}, 0, .{}, &ex);
    // [sig] <pk> CHECKSIGADD leaves only two elements: sig, pk
    const script = pk33_check ++ [_]u8{0xba};
    try testing.expectError(error.InvalidStackOperation, tapRun(&script, &.{"\x01"}, 100, .{}, &ex));
    try testing.expectError(error.MinimalIf, tapRun(&.{ 0x52, 0x63, 0x51, 0x68 }, &.{}, 0, .{}, &ex));
    try testing.expectError(error.MinimalIf, tapRun(&.{ 0x01, 0x00, 0x63, 0x51, 0x68 }, &.{}, 0, .{}, &ex));
    try tapRun(&.{ 0x51, 0x63, 0x51, 0x68 }, &.{}, 0, .{}, &ex);
    // the legacy disabled-opcode check is not applied to a tapscript leaf (OP_SUCCESSx is
    // resolved by the caller's pre-scan): an unexecuted OP_CAT is just skipped,
    // an executed one is an unknown opcode
    try tapRun(&.{ 0x00, 0x63, 0x7e, 0x68, 0x51 }, &.{}, 0, .{}, &ex);
    try testing.expectError(error.BadOpcode, tapRun(&.{0x7e}, &.{}, 0, .{}, &ex));
}

fn runWith(script: []const u8, sv: SigVersion, flags: ScriptFlags) EvalError!void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var stack: Stack = .empty;
    return eval(arena.allocator(), &stack, script, dummyCtx(), sv, flags);
}

test "conditionals: reserved VERIF/VERNOTIF fail even unexecuted; nested unexecuted IF pops nothing" {
    try testing.expectError(error.BadOpcode, run(&.{ 0x00, 0x63, 0x65, 0x68 }));
    try testing.expectError(error.BadOpcode, run(&.{ 0x00, 0x63, 0x66, 0x68 }));
    // 0 IF 1 IF 2 ENDIF ENDIF 3 leaves exactly the 3
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var stack: Stack = .empty;
    try eval(arena.allocator(), &stack, &.{ 0x00, 0x63, 0x51, 0x63, 0x52, 0x68, 0x68, 0x53 }, dummyCtx(), .base, ScriptFlags.none);
    try testing.expectEqual(@as(usize, 1), stack.items.len);
    try testing.expectEqualSlices(u8, &.{3}, stack.items[0]);
}

test "OP_CODESEPARATOR policy (const_scriptcode) applies to legacy scripts only" {
    try runWith(&.{ 0xab, 0x51 }, .witness_v0, .{ .const_scriptcode = true });
    try testing.expectError(error.OpCodeseparator, runWith(&.{ 0xab, 0x51 }, .base, .{ .const_scriptcode = true }));
    try runWith(&.{ 0xab, 0x51 }, .base, ScriptFlags.none);
}

test "limits: exactly at the bound passes (10000 octets, 1000 elements, 201 non-push opcodes, OP_16 is a push)" {
    const a = testing.allocator;
    var big: std.ArrayList(u8) = .empty;
    defer big.deinit(a);
    var i: usize = 0;
    while (i < 19) : (i += 1) {
        try big.appendSlice(a, &.{ 0x4d, 0x08, 0x02 });
        try big.appendNTimes(a, 0xaa, 520);
    }
    try big.append(a, 62);
    try big.appendNTimes(a, 0xaa, 62);
    try testing.expectEqual(@as(usize, limits.max_script_size), big.items.len);
    try runWith(big.items, .base, ScriptFlags.none);
    try big.append(a, 0x61);
    try testing.expectError(error.ScriptSize, runWith(big.items, .base, ScriptFlags.none));

    var ones: std.ArrayList(u8) = .empty;
    defer ones.deinit(a);
    try ones.appendNTimes(a, 0x51, limits.max_stack_size);
    try runWith(ones.items, .base, ScriptFlags.none);
    try ones.append(a, 0x51);
    try testing.expectError(error.StackSize, runWith(ones.items, .base, ScriptFlags.none));

    // OP_1..OP_16 are not metered; 250 of them stay far below the stack bound
    var sixteens: std.ArrayList(u8) = .empty;
    defer sixteens.deinit(a);
    try sixteens.appendNTimes(a, 0x60, 250);
    try runWith(sixteens.items, .base, ScriptFlags.none);
    // exactly 201 metered opcodes pass, 202 do not
    var nops: std.ArrayList(u8) = .empty;
    defer nops.deinit(a);
    try nops.appendNTimes(a, 0x61, limits.max_ops_per_script);
    try runWith(nops.items, .base, ScriptFlags.none);
    try nops.append(a, 0x61);
    try testing.expectError(error.OpCount, runWith(nops.items, .base, ScriptFlags.none));
    // a tapscript leaf has neither the size nor the op-count bound
    var ex: ExecData = undefined;
    try tapRun(nops.items, &.{}, 0, .{}, &ex);
}

fn lockCtx(a: Allocator, version: i32, locktime: u32, sequence: u32) !TxContext {
    const vin = try a.alloc(bitcointx.TxIn, 1);
    vin[0] = .{ .prevout = .{ .txid = @as([32]u8, @splat(0)), .vout = 0 }, .script_sig = &.{}, .sequence = sequence };
    return .{
        .tx = .{ .version = version, .vin = vin, .vout = &.{}, .witness = &.{}, .locktime = locktime, .has_witness = false },
        .input_index = 0,
        .spent_outputs = &.{},
    };
}

fn runLock(script: []const u8, ctx: TxContext, flags: ScriptFlags) EvalError!void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var stack: Stack = .empty;
    return eval(arena.allocator(), &stack, script, ctx, .base, flags);
}

test "CLTV / CSV: operand typing, policy NOPs, disable flags and the 16-bit mask" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cltv: ScriptFlags = .{ .checklocktimeverify = true };
    const csv: ScriptFlags = .{ .checksequenceverify = true };
    // inactive opcodes are NOP2/NOP3, which the upgradable-NOP policy rejects
    try testing.expectError(error.DiscourageUpgradableNops, runLock(&.{ 0x51, 0xb1 }, try lockCtx(a, 1, 0, 0), .{ .discourage_upgradable_nops = true }));
    try testing.expectError(error.DiscourageUpgradableNops, runLock(&.{ 0x51, 0xb2 }, try lockCtx(a, 1, 0, 0), .{ .discourage_upgradable_nops = true }));
    // non-minimal / over-long operands are UNKNOWN_ERROR, not a locktime error
    var minimal = cltv;
    minimal.minimaldata = true;
    const nonmin = [_]u8{ 0x02, 0x05, 0x00, 0xb1 };
    try runLock(&nonmin, try lockCtx(a, 1, 10, 0), cltv);
    try testing.expectError(error.UnknownError, runLock(&nonmin, try lockCtx(a, 1, 10, 0), minimal));
    try testing.expectError(error.UnknownError, runLock(&.{ 0x06, 1, 2, 3, 4, 5, 6, 0xb1 }, try lockCtx(a, 1, 10, 0), cltv));
    var csv_min = csv;
    csv_min.minimaldata = true;
    const nonmin_csv = [_]u8{ 0x02, 0x05, 0x00, 0xb2 };
    try runLock(&nonmin_csv, try lockCtx(a, 2, 0, 9), csv);
    try testing.expectError(error.UnknownError, runLock(&nonmin_csv, try lockCtx(a, 2, 0, 9), csv_min));
    try testing.expectError(error.UnknownError, runLock(&.{ 0x06, 1, 2, 3, 4, 5, 6, 0xb2 }, try lockCtx(a, 2, 0, 9), csv));
    // CSV: the input's own disable flag rejects, the 16-bit mask includes bit 15
    try runLock(&.{ 0x51, 0xb2 }, try lockCtx(a, 2, 0, 1), csv);
    try testing.expectError(error.UnsatisfiedLocktime, runLock(&.{ 0x51, 0xb2 }, try lockCtx(a, 2, 0, 0x80000001), csv));
    const arg_8000 = [_]u8{ 0x03, 0x00, 0x80, 0x00, 0xb2 };
    try testing.expectError(error.UnsatisfiedLocktime, runLock(&arg_8000, try lockCtx(a, 2, 0, 1), csv));
    try runLock(&arg_8000, try lockCtx(a, 2, 0, 0x8000), csv);
}
