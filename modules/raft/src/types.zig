// SPDX-License-Identifier: MIT

//! types — the mechanical wire layer: scalar aliases, the log-entry record, the
//! four Raft RPCs (RequestVote req/resp, AppendEntries req/resp) with their
//! byte codecs, and the persistent-state (de)serialization the durability model
//! rests on. Pure data + mechanical (de)serialization ONLY — no consensus-safety
//! logic lives here (that is `safety.zig`, the Fable core). Modeled on the RPC
//! message set of Ongaro & Ousterhout, "In Search of an Understandable Consensus
//! Algorithm" (extended version), Figure 2.
//!
//! ## Decoding fails closed
//!
//! Every `decode` / `deserialize` here returns `DecodeError!T` and validates
//! each field against the buffer BEFORE indexing it. A peer's RPC bytes are
//! untrusted input: in the sim they only ever come from this module's own
//! `encode`, but the codec is the module's outer boundary and a consensus
//! implementation that can be crashed by one malformed datagram has no
//! availability story at all. Concretely, before this was enforced:
//!
//!  - any short payload panicked on an out-of-bounds index (`decode(&[_]u8{0})`
//!    → "index out of bounds: index 9, len 1");
//!  - an undefined RPC tag or entry-kind byte panicked on `@enumFromInt`
//!    ("invalid enum value") — a validity fault, not a length fault;
//!  - `AppendEntriesReq.decode` took its entry count off the wire and guarded
//!    it with `std.debug.assert`, which is compiled out when safety is off:
//!    a 39-byte message declaring 65535 entries wrote past the caller's
//!    8-element stack array (measured: SIGSEGV in `ReleaseFast`). An
//!    out-of-bounds WRITE from two attacker-chosen bytes.
//!  - `PersistentState.deserialize` allocated its entry count off the wire
//!    with no check that the buffer could back it — the same unbounded-count
//!    class fixed in `threshold_ecdsa.PublicKeys.fromBytesAlloc`.
//!
//! A count or length field is therefore always checked against the REMAINING
//! buffer before it is looped on or allocated from, never after.

const std = @import("std");
const netsim = @import("netsim");
const Allocator = std.mem.Allocator;

/// A monotonically-increasing election term (Raft's logical clock). 0 is the
/// pre-election bootstrap term; real terms start at 1.
pub const Term = u64;

/// Ceiling on a wire-carried `Term`. `startElection` does an unconditional
/// `current_term += 1` on every election timeout (`server.zig`); a peer that
/// could push a node's `current_term` to `maxInt(Term)` would turn that
/// increment into a panic under Debug/ReleaseSafe or a wrap to 0 — a term
/// *regression* — under ReleaseFast, exactly what `observeTerm` exists to
/// rule out. One term of headroom below `maxInt` is far more than any real
/// cluster reaches; every other field (`term = 0` included) is otherwise
/// unrestricted.
pub const max_term: Term = std.math.maxInt(Term) - 1;

/// Highest log index taken from outside (a peer's frame or message, a restore
/// image). A log grows by one entry at a time and never gets near it; the other
/// half of the range is headroom so that `index + 1` and `index + n` after an
/// accepted value cannot overflow.
pub const max_log_index: LogIndex = std.math.maxInt(LogIndex) >> 1;

fn checkTerm(term: Term) DecodeError!void {
    if (term > max_term) return error.InvalidEncoding;
}

/// A 1-based position in the replicated log. 0 is the sentinel "before the first
/// entry" (an empty log has `lastIndex() == 0`, `lastTerm() == 0`).
pub const LogIndex = u64;

/// A Raft server's identity — its `netsim` node id.
pub const NodeId = netsim.NodeId;

/// The opaque state-machine command a log entry carries. Real Raft replicates
/// arbitrary bytes; the sim uses a `u64` so that "two nodes applied DIFFERENT
/// commands at the same index" (a State Machine Safety violation) is detectable
/// by value equality with zero allocation.
pub const Command = u64;

/// A candidate's `voted_for` slot uses this sentinel on the wire / in the
/// persistent image to mean "did not vote this term" (there is no `?NodeId` on
/// the wire).
pub const no_vote: NodeId = 0xFFFF_FFFF;

/// The three log-entry kinds. `noop` is the empty entry a fresh leader appends
/// to commit prior-term entries indirectly (the Figure-8 mechanism); `config`
/// carries a whole membership (`message.Membership`; SPEC.md § Membership changes).
pub const EntryKind = enum(u8) { noop = 0, command = 1, config = 2 };

/// Why a buffer could not be decoded. Same vocabulary as the other wire
/// decoders in this library (`pbb.DecodeError`, `isis`'s TLV iterator): a
/// length problem is `Truncated`, a well-sized but impossible field is
/// `InvalidEncoding`.
pub const DecodeError = error{
    /// Fewer bytes than the fixed fields being read require, or a declared
    /// entry count the remaining bytes cannot back.
    Truncated,
    /// The bytes are long enough but a field is semantically impossible: an
    /// undefined RPC tag or entry-kind byte, or an entry count above
    /// `max_entries_per_msg`.
    InvalidEncoding,
};

/// A bool is one octet, 0 or 1 (as `message.zig` decodes it); any other value is not a
/// message this codec wrote.
fn boolFrom(b: u8) DecodeError!bool {
    return switch (b) {
        0 => false,
        1 => true,
        else => error.InvalidEncoding,
    };
}

/// Validate an entry-kind byte instead of `@enumFromInt`-ing it, which panics
/// with "invalid enum value" for anything outside the three defined kinds.
fn entryKindFrom(b: u8) DecodeError!EntryKind {
    return switch (b) {
        @backingInt(EntryKind.noop) => .noop,
        @backingInt(EntryKind.command) => .command,
        @backingInt(EntryKind.config) => .config,
        else => error.InvalidEncoding,
    };
}

/// One replicated log entry: the term in which the leader that created it was in
/// power, its kind, and its command payload.
pub const LogEntry = struct {
    term: Term,
    kind: EntryKind = .command,
    command: Command = 0,

    pub const wire_len = 17; // term(8) + kind(1) + command(8)

    pub fn encode(self: LogEntry, buf: *[wire_len]u8) void {
        std.mem.writeInt(u64, buf[0..8], self.term, .little);
        buf[8] = @backingInt(self.kind);
        std.mem.writeInt(u64, buf[9..17], self.command, .little);
    }

    pub fn decode(b: []const u8) DecodeError!LogEntry {
        if (b.len < wire_len) return error.Truncated;
        return .{
            .term = std.mem.readInt(u64, b[0..8], .little),
            .kind = try entryKindFrom(b[8]),
            .command = std.mem.readInt(u64, b[9..17], .little),
        };
    }
};

/// Upper bound on entries carried in a single AppendEntries in the sim — keeps
/// the wire buffer a fixed stack size. A real deployment streams unbounded
/// batches; the harness's small `until` never needs more.
pub const max_entries_per_msg = 8;

/// The message kinds this module puts on a `netsim` link, tagged by payload[0].
pub const RpcTag = enum(u8) {
    request_vote_req = 0,
    request_vote_resp = 1,
    append_entries_req = 2,
    append_entries_resp = 3,
};

/// Read the RPC tag off an untrusted payload. Rejects an empty buffer and any
/// byte outside the four defined tags — `@enumFromInt` on a raw wire byte
/// panics, and this is the FIRST thing done with every inbound datagram, so a
/// fail-closed decoder behind a panicking tag read would never be reached.
pub fn tagOf(payload: []const u8) DecodeError!RpcTag {
    if (payload.len < 1) return error.Truncated;
    return switch (payload[0]) {
        @backingInt(RpcTag.request_vote_req) => .request_vote_req,
        @backingInt(RpcTag.request_vote_resp) => .request_vote_resp,
        @backingInt(RpcTag.append_entries_req) => .append_entries_req,
        @backingInt(RpcTag.append_entries_resp) => .append_entries_resp,
        else => error.InvalidEncoding,
    };
}

// ── RequestVote (Figure 2) ──────────────────────────────────────────────────

pub const RequestVoteReq = struct {
    term: Term,
    candidate_id: NodeId,
    last_log_index: LogIndex,
    last_log_term: Term,

    pub const wire_len = 1 + 8 + 4 + 8 + 8; // = 29

    pub fn encode(self: RequestVoteReq, buf: *[wire_len]u8) void {
        buf[0] = @backingInt(RpcTag.request_vote_req);
        std.mem.writeInt(u64, buf[1..9], self.term, .little);
        std.mem.writeInt(u32, buf[9..13], self.candidate_id, .little);
        std.mem.writeInt(u64, buf[13..21], self.last_log_index, .little);
        std.mem.writeInt(u64, buf[21..29], self.last_log_term, .little);
    }

    pub fn decode(p: []const u8) DecodeError!RequestVoteReq {
        if (p.len < wire_len) return error.Truncated;
        const term = std.mem.readInt(u64, p[1..9], .little);
        try checkTerm(term);
        return .{
            .term = term,
            .candidate_id = std.mem.readInt(u32, p[9..13], .little),
            .last_log_index = std.mem.readInt(u64, p[13..21], .little),
            .last_log_term = std.mem.readInt(u64, p[21..29], .little),
        };
    }
};

pub const RequestVoteResp = struct {
    term: Term,
    vote_granted: bool,

    pub const wire_len = 1 + 8 + 1; // = 10

    pub fn encode(self: RequestVoteResp, buf: *[wire_len]u8) void {
        buf[0] = @backingInt(RpcTag.request_vote_resp);
        std.mem.writeInt(u64, buf[1..9], self.term, .little);
        buf[9] = @intFromBool(self.vote_granted);
    }

    pub fn decode(p: []const u8) DecodeError!RequestVoteResp {
        if (p.len < wire_len) return error.Truncated;
        const term = std.mem.readInt(u64, p[1..9], .little);
        try checkTerm(term);
        return .{
            .term = term,
            .vote_granted = try boolFrom(p[9]),
        };
    }
};

// ── AppendEntries (Figure 2) ────────────────────────────────────────────────

pub const AppendEntriesReq = struct {
    term: Term,
    leader_id: NodeId,
    prev_log_index: LogIndex,
    prev_log_term: Term,
    entries: []const LogEntry,
    leader_commit: LogIndex,

    pub const header_len = 1 + 8 + 4 + 8 + 8 + 8 + 2; // = 39 (…count is a u16)
    pub const max_wire = header_len + max_entries_per_msg * LogEntry.wire_len;

    /// Encode into `buf`; returns the number of bytes written.
    pub fn encode(self: AppendEntriesReq, buf: *[max_wire]u8) usize {
        if (self.entries.len > max_entries_per_msg) @panic("raft: AppendEntriesReq.encode: more than max_entries_per_msg entries");
        buf[0] = @backingInt(RpcTag.append_entries_req);
        std.mem.writeInt(u64, buf[1..9], self.term, .little);
        std.mem.writeInt(u32, buf[9..13], self.leader_id, .little);
        std.mem.writeInt(u64, buf[13..21], self.prev_log_index, .little);
        std.mem.writeInt(u64, buf[21..29], self.prev_log_term, .little);
        std.mem.writeInt(u64, buf[29..37], self.leader_commit, .little);
        std.mem.writeInt(u16, buf[37..39], @intCast(self.entries.len), .little);
        var off: usize = header_len;
        for (self.entries) |e| {
            e.encode(buf[off..][0..LogEntry.wire_len]);
            off += LogEntry.wire_len;
        }
        return off;
    }

    /// Decode, materializing the entries into caller-owned `out`. The returned
    /// value's `entries` slice borrows `out[0..count]`.
    ///
    /// `count` is read off the wire and therefore bounded TWICE before the loop
    /// runs: once against `out`'s fixed capacity and once against the bytes
    /// actually present. This used to be a `std.debug.assert`, which is
    /// compiled out whenever safety is off — a 39-byte message declaring 65535
    /// entries then wrote ~1.5 MB past an 8-element stack array (measured:
    /// SIGSEGV under `ReleaseFast`). An assert is a statement about our own
    /// bugs; a wire field is someone else's input and needs a real check.
    pub fn decode(p: []const u8, out: *[max_entries_per_msg]LogEntry) DecodeError!AppendEntriesReq {
        if (p.len < header_len) return error.Truncated;
        const term = std.mem.readInt(u64, p[1..9], .little);
        try checkTerm(term);
        const count = std.mem.readInt(u16, p[37..39], .little);
        if (count > max_entries_per_msg) return error.InvalidEncoding;
        // Only now is `count` known to fit `out`; check the payload can back it
        // before reading a single entry.
        if ((p.len - header_len) / LogEntry.wire_len < count) return error.Truncated;
        var off: usize = header_len;
        var i: usize = 0;
        while (i < count) : (i += 1) {
            out[i] = try LogEntry.decode(p[off..][0..LogEntry.wire_len]);
            off += LogEntry.wire_len;
        }
        return .{
            .term = term,
            .leader_id = std.mem.readInt(u32, p[9..13], .little),
            .prev_log_index = std.mem.readInt(u64, p[13..21], .little),
            .prev_log_term = std.mem.readInt(u64, p[21..29], .little),
            .entries = out[0..count],
            .leader_commit = std.mem.readInt(u64, p[29..37], .little),
        };
    }
};

pub const AppendEntriesResp = struct {
    term: Term,
    success: bool,
    /// On success, the highest index the follower VERIFIED against the leader —
    /// `prevLogIndex + entries.len` of the request it is acking (the core's
    /// `AppendOutcome.match_index` verdict), NOT its raw last log index. The
    /// follower's log may extend past the verified region with a stale tail an
    /// RPC neither checked nor truncated; advertising that tail would let the
    /// leader count unverified entries toward a commit majority. The leader uses
    /// this to advance `matchIndex`/`nextIndex` without pairing replies to
    /// requests. 0 (meaningless) on failure.
    match_index: LogIndex,

    pub const wire_len = 1 + 8 + 1 + 8; // = 18

    pub fn encode(self: AppendEntriesResp, buf: *[wire_len]u8) void {
        buf[0] = @backingInt(RpcTag.append_entries_resp);
        std.mem.writeInt(u64, buf[1..9], self.term, .little);
        buf[9] = @intFromBool(self.success);
        std.mem.writeInt(u64, buf[10..18], self.match_index, .little);
    }

    pub fn decode(p: []const u8) DecodeError!AppendEntriesResp {
        if (p.len < wire_len) return error.Truncated;
        const term = std.mem.readInt(u64, p[1..9], .little);
        try checkTerm(term);
        return .{
            .term = term,
            .success = try boolFrom(p[9]),
            .match_index = std.mem.readInt(u64, p[10..18], .little),
        };
    }
};

// ── persistent-state serialization (the durability model) ───────────────────
//
// Raft's crash-durability contract (Figure 2 "Persistent state"): `currentTerm`,
// `votedFor`, and `log[]` MUST survive a crash (be on stable storage before an
// RPC is answered); everything else (commitIndex, lastApplied, role,
// nextIndex[], matchIndex[]) is volatile and rebuilt on restart. `PersistentState`
// is exactly that durable triple, with a byte codec standing in for the disk
// write. In the sim, a node crash clears only volatile state; on restart the
// server reloads this image (see server.zig) — so the codec is what makes
// "restart re-enters with its term/vote/log intact" a real, tested property.

pub const PersistentState = struct {
    current_term: Term = 0,
    voted_for: NodeId = no_vote,
    /// Owned by the deserializer's arena on decode; borrowed on encode.
    log: []const LogEntry = &.{},

    /// Serialize to a fresh gpa-owned byte image. Caller frees the slice.
    pub fn serialize(self: PersistentState, gpa: Allocator) Allocator.Error![]u8 {
        const total = header_len + self.log.len * LogEntry.wire_len;
        const buf = try gpa.alloc(u8, total);
        std.mem.writeInt(u64, buf[0..8], self.current_term, .little);
        std.mem.writeInt(u32, buf[8..12], self.voted_for, .little);
        std.mem.writeInt(u32, buf[12..16], @intCast(self.log.len), .little);
        var off: usize = header_len;
        for (self.log) |e| {
            e.encode(buf[off..][0..LogEntry.wire_len]);
            off += LogEntry.wire_len;
        }
        return buf;
    }

    pub const header_len = 8 + 4 + 4; // term(8) + voted_for(4) + log count(4)

    /// Deserialize; the returned `log` slice is gpa-owned (free with
    /// `gpa.free(state.log)`).
    ///
    /// The stored image is the crash-recovery path, so it is not "our own
    /// bytes" in any meaningful sense — it is whatever survived the crash, or
    /// whatever is on the disk now. The entry count is validated against the
    /// remaining bytes BEFORE `alloc`, the same guard
    /// `threshold_ecdsa.PublicKeys.fromBytesAlloc` uses: without it a 16-byte
    /// image declaring 1_000_000 entries allocated 24 MB and then read far past
    /// the buffer (measured: "index out of bounds: index 33, len 16"), and
    /// `0xFFFFFFFF` demanded ~103 GB. With safety off that read would silently
    /// pull adjacent heap into the replicated log.
    pub fn deserialize(gpa: Allocator, bytes: []const u8) (Allocator.Error || DecodeError)!PersistentState {
        if (bytes.len < header_len) return error.Truncated;
        const term = std.mem.readInt(u64, bytes[0..8], .little);
        const voted = std.mem.readInt(u32, bytes[8..12], .little);
        const n = std.mem.readInt(u32, bytes[12..16], .little);
        if ((bytes.len - header_len) / LogEntry.wire_len < n) return error.Truncated;
        const log = try gpa.alloc(LogEntry, n);
        errdefer gpa.free(log);
        var off: usize = header_len;
        var i: usize = 0;
        while (i < n) : (i += 1) {
            log[i] = try LogEntry.decode(bytes[off..][0..LogEntry.wire_len]);
            off += LogEntry.wire_len;
        }
        return .{ .current_term = term, .voted_for = voted, .log = log };
    }
};

// ── tests (all mechanical — no consensus logic touched) ─────────────────────

const testing = std.testing;

test "LogEntry round-trips through its wire encoding" {
    var buf: [LogEntry.wire_len]u8 = undefined;
    const e = LogEntry{ .term = 7, .kind = .config, .command = 0xDEAD_BEEF };
    e.encode(&buf);
    const d = try LogEntry.decode(&buf);
    try testing.expectEqual(e.term, d.term);
    try testing.expectEqual(e.kind, d.kind);
    try testing.expectEqual(e.command, d.command);
}

test "RequestVote req/resp round-trip + tag" {
    var rq: [RequestVoteReq.wire_len]u8 = undefined;
    const req = RequestVoteReq{ .term = 3, .candidate_id = 2, .last_log_index = 9, .last_log_term = 2 };
    req.encode(&rq);
    try testing.expectEqual(RpcTag.request_vote_req, try tagOf(&rq));
    const rd = try RequestVoteReq.decode(&rq);
    try testing.expectEqual(req.term, rd.term);
    try testing.expectEqual(req.candidate_id, rd.candidate_id);
    try testing.expectEqual(req.last_log_index, rd.last_log_index);
    try testing.expectEqual(req.last_log_term, rd.last_log_term);

    var rs: [RequestVoteResp.wire_len]u8 = undefined;
    const resp = RequestVoteResp{ .term = 3, .vote_granted = true };
    resp.encode(&rs);
    try testing.expectEqual(RpcTag.request_vote_resp, try tagOf(&rs));
    const sd = try RequestVoteResp.decode(&rs);
    try testing.expectEqual(resp.term, sd.term);
    try testing.expectEqual(resp.vote_granted, sd.vote_granted);
}

test "AppendEntries req round-trips including a multi-entry batch" {
    const entries = [_]LogEntry{
        .{ .term = 2, .command = 100 },
        .{ .term = 2, .command = 101 },
        .{ .term = 3, .kind = .noop, .command = 0 },
    };
    const req = AppendEntriesReq{
        .term = 3,
        .leader_id = 1,
        .prev_log_index = 5,
        .prev_log_term = 2,
        .entries = &entries,
        .leader_commit = 4,
    };
    var buf: [AppendEntriesReq.max_wire]u8 = undefined;
    const n = req.encode(&buf);
    try testing.expectEqual(RpcTag.append_entries_req, try tagOf(buf[0..n]));

    var scratch: [max_entries_per_msg]LogEntry = undefined;
    const d = try AppendEntriesReq.decode(buf[0..n], &scratch);
    try testing.expectEqual(req.term, d.term);
    try testing.expectEqual(req.leader_id, d.leader_id);
    try testing.expectEqual(req.prev_log_index, d.prev_log_index);
    try testing.expectEqual(req.prev_log_term, d.prev_log_term);
    try testing.expectEqual(req.leader_commit, d.leader_commit);
    try testing.expectEqual(@as(usize, 3), d.entries.len);
    for (entries, d.entries) |a, b| {
        try testing.expectEqual(a.term, b.term);
        try testing.expectEqual(a.kind, b.kind);
        try testing.expectEqual(a.command, b.command);
    }
}

test "AppendEntries req round-trips an empty (heartbeat) batch" {
    const req = AppendEntriesReq{
        .term = 4,
        .leader_id = 0,
        .prev_log_index = 0,
        .prev_log_term = 0,
        .entries = &.{},
        .leader_commit = 0,
    };
    var buf: [AppendEntriesReq.max_wire]u8 = undefined;
    const n = req.encode(&buf);
    try testing.expectEqual(@as(usize, AppendEntriesReq.header_len), n);
    var scratch: [max_entries_per_msg]LogEntry = undefined;
    const d = try AppendEntriesReq.decode(buf[0..n], &scratch);
    try testing.expectEqual(@as(usize, 0), d.entries.len);
}

test "AppendEntries resp round-trips" {
    var buf: [AppendEntriesResp.wire_len]u8 = undefined;
    const resp = AppendEntriesResp{ .term = 5, .success = true, .match_index = 12 };
    resp.encode(&buf);
    const d = try AppendEntriesResp.decode(&buf);
    try testing.expectEqual(resp.term, d.term);
    try testing.expectEqual(resp.success, d.success);
    try testing.expectEqual(resp.match_index, d.match_index);
}

test "PersistentState survives a serialize/deserialize round-trip (the durability contract)" {
    const gpa = testing.allocator;
    const entries = [_]LogEntry{
        .{ .term = 1, .command = 42 },
        .{ .term = 2, .command = 43 },
    };
    const ps = PersistentState{ .current_term = 2, .voted_for = 3, .log = &entries };
    const bytes = try ps.serialize(gpa);
    defer gpa.free(bytes);

    const back = try PersistentState.deserialize(gpa, bytes);
    defer gpa.free(back.log);
    try testing.expectEqual(ps.current_term, back.current_term);
    try testing.expectEqual(ps.voted_for, back.voted_for);
    try testing.expectEqual(ps.log.len, back.log.len);
    for (entries, back.log) |a, b| {
        try testing.expectEqual(a.term, b.term);
        try testing.expectEqual(a.command, b.command);
    }
}

test "PersistentState with an empty log and no vote round-trips" {
    const gpa = testing.allocator;
    const ps = PersistentState{};
    const bytes = try ps.serialize(gpa);
    defer gpa.free(bytes);
    const back = try PersistentState.deserialize(gpa, bytes);
    defer gpa.free(back.log);
    try testing.expectEqual(@as(Term, 0), back.current_term);
    try testing.expectEqual(no_vote, back.voted_for);
    try testing.expectEqual(@as(usize, 0), back.log.len);
}

// ── rejection tests: every decoder fails closed ─────────────────────────────
//
// Each of these inputs previously PANICKED (out-of-bounds index, "invalid enum
// value", or — for `AppendEntriesReq` with safety off — an out-of-bounds write
// past the caller's 8-element array).

test "decoders reject every input too short for their fixed fields" {
    try testing.expectError(error.Truncated, tagOf(&[_]u8{}));
    try testing.expectError(error.Truncated, LogEntry.decode(&@as([LogEntry.wire_len - 1]u8, @splat(0))));
    // The exact reproducer from the bug report.
    try testing.expectError(error.Truncated, RequestVoteReq.decode(&[_]u8{0}));
    try testing.expectError(error.Truncated, RequestVoteResp.decode(&[_]u8{0}));
    try testing.expectError(error.Truncated, AppendEntriesResp.decode(&[_]u8{0}));

    var scratch: [max_entries_per_msg]LogEntry = undefined;
    try testing.expectError(error.Truncated, AppendEntriesReq.decode(&[_]u8{0}, &scratch));

    // Every prefix of a valid encoding is rejected, none panics.
    var rq: [RequestVoteReq.wire_len]u8 = undefined;
    (RequestVoteReq{ .term = 1, .candidate_id = 0, .last_log_index = 0, .last_log_term = 0 }).encode(&rq);
    for (0..rq.len) |n| try testing.expectError(error.Truncated, RequestVoteReq.decode(rq[0..n]));
    _ = try RequestVoteReq.decode(&rq); // the full buffer still decodes
}

test "decoders reject undefined tag and entry-kind bytes" {
    for (4..256) |b| try testing.expectError(error.InvalidEncoding, tagOf(&[_]u8{@intCast(b)}));
    var e = @as([LogEntry.wire_len]u8, @splat(0));
    for (3..256) |b| {
        e[8] = @intCast(b);
        try testing.expectError(error.InvalidEncoding, LogEntry.decode(&e));
    }
    for (0..3) |b| {
        e[8] = @intCast(b);
        _ = try LogEntry.decode(&e); // the three defined kinds still decode
    }
}

test "decoders reject a wire term that would overflow the next election increment" {
    // `startElection` does an unconditional `current_term += 1` on every
    // election timeout; a peer that could push a node to `maxInt(Term)` turns
    // that increment into a panic under Debug/ReleaseSafe or a wrap to 0 — a
    // term REGRESSION — under ReleaseFast. `max_term` reserves one term of
    // headroom so the increment always fits; pin the literal relationship,
    // not just the fact that some ceiling exists.
    try testing.expectEqual(@as(Term, std.math.maxInt(Term) - 1), max_term);

    // RequestVoteReq: rejected one past the ceiling, still works AT it.
    {
        var rq: [RequestVoteReq.wire_len]u8 = undefined;
        (RequestVoteReq{ .term = max_term + 1, .candidate_id = 0, .last_log_index = 0, .last_log_term = 0 }).encode(&rq);
        try testing.expectError(error.InvalidEncoding, RequestVoteReq.decode(&rq));
        (RequestVoteReq{ .term = max_term, .candidate_id = 0, .last_log_index = 0, .last_log_term = 0 }).encode(&rq);
        try testing.expectEqual(max_term, (try RequestVoteReq.decode(&rq)).term);
    }

    // RequestVoteResp
    {
        var rs: [RequestVoteResp.wire_len]u8 = undefined;
        (RequestVoteResp{ .term = max_term + 1, .vote_granted = false }).encode(&rs);
        try testing.expectError(error.InvalidEncoding, RequestVoteResp.decode(&rs));
        (RequestVoteResp{ .term = max_term, .vote_granted = false }).encode(&rs);
        try testing.expectEqual(max_term, (try RequestVoteResp.decode(&rs)).term);
    }

    // AppendEntriesReq — the RPC F5 also guards; term-bound check must run
    // independently of the entry-count check.
    {
        var scratch: [max_entries_per_msg]LogEntry = undefined;
        var buf: [AppendEntriesReq.max_wire]u8 = undefined;
        const bad = AppendEntriesReq{ .term = max_term + 1, .leader_id = 0, .prev_log_index = 0, .prev_log_term = 0, .entries = &.{}, .leader_commit = 0 };
        var n = bad.encode(&buf);
        try testing.expectError(error.InvalidEncoding, AppendEntriesReq.decode(buf[0..n], &scratch));
        const good = AppendEntriesReq{ .term = max_term, .leader_id = 0, .prev_log_index = 0, .prev_log_term = 0, .entries = &.{}, .leader_commit = 0 };
        n = good.encode(&buf);
        try testing.expectEqual(max_term, (try AppendEntriesReq.decode(buf[0..n], &scratch)).term);
    }

    // AppendEntriesResp
    {
        var buf: [AppendEntriesResp.wire_len]u8 = undefined;
        (AppendEntriesResp{ .term = max_term + 1, .success = false, .match_index = 0 }).encode(&buf);
        try testing.expectError(error.InvalidEncoding, AppendEntriesResp.decode(&buf));
        (AppendEntriesResp{ .term = max_term, .success = false, .match_index = 0 }).encode(&buf);
        try testing.expectEqual(max_term, (try AppendEntriesResp.decode(&buf)).term);
    }
}

test "AppendEntriesReq rejects a wire entry count the buffer cannot back" {
    // Pin the constant to the literal the boundary check below depends on. If
    // `max_entries_per_msg` is ever resized, this line goes red first and says
    // so, instead of silently moving the boundary the next assertion checks.
    try testing.expectEqual(@as(comptime_int, 8), max_entries_per_msg);

    var scratch: [max_entries_per_msg]LogEntry = undefined;

    // The buffer-overrun boundary itself: one entry more than `scratch` can
    // hold must already be rejected. Driven off the constant (so it still
    // fires if the array is ever resized), not just off an arbitrarily large
    // count — a bound anywhere in [9, 65534] would pass a bare "reject 0xFFFF"
    // check, including one that has quietly stopped protecting `scratch`.
    var p = @as([AppendEntriesReq.header_len]u8, @splat(0));
    std.mem.writeInt(u16, p[37..39], max_entries_per_msg + 1, .little);
    try testing.expectError(error.InvalidEncoding, AppendEntriesReq.decode(&p, &scratch));

    // A bare header claiming 65535 entries. This is the out-of-bounds WRITE:
    // with safety off the old `std.debug.assert` vanished and the loop wrote
    // ~1.5 MB past `scratch` (measured: SIGSEGV under ReleaseFast).
    std.mem.writeInt(u16, p[37..39], 0xFFFF, .little);
    try testing.expectError(error.InvalidEncoding, AppendEntriesReq.decode(&p, &scratch));

    // A count that fits `scratch` but that the payload does not carry: caught
    // as Truncated, before the loop reads anything.
    std.mem.writeInt(u16, p[37..39], max_entries_per_msg, .little);
    try testing.expectError(error.Truncated, AppendEntriesReq.decode(&p, &scratch));

    // One entry short of the declared count is still rejected.
    var q = @as([AppendEntriesReq.header_len + 2 * LogEntry.wire_len]u8, @splat(0));
    std.mem.writeInt(u16, q[37..39], 3, .little);
    try testing.expectError(error.Truncated, AppendEntriesReq.decode(&q, &scratch));
    std.mem.writeInt(u16, q[37..39], 2, .little);
    try testing.expectEqual(@as(usize, 2), (try AppendEntriesReq.decode(&q, &scratch)).entries.len);
}

test "PersistentState.deserialize rejects a log count the image cannot back" {
    const gpa = testing.allocator;
    try testing.expectError(error.Truncated, PersistentState.deserialize(gpa, &@as([15]u8, @splat(0))));

    // 16 bytes claiming 1_000_000 entries: previously allocated 24 MB and then
    // read far past the buffer ("index out of bounds: index 33, len 16").
    var b = @as([PersistentState.header_len]u8, @splat(0));
    std.mem.writeInt(u32, b[12..16], 1_000_000, .little);
    try testing.expectError(error.Truncated, PersistentState.deserialize(gpa, &b));

    // 0xFFFFFFFF demanded ~103 GB; rejected before `alloc` is reached.
    std.mem.writeInt(u32, b[12..16], 0xFFFF_FFFF, .little);
    try testing.expectError(error.Truncated, PersistentState.deserialize(gpa, &b));

    // A truthful count still round-trips (the guard is not over-tight).
    std.mem.writeInt(u32, b[12..16], 0, .little);
    const st = try PersistentState.deserialize(gpa, &b);
    defer gpa.free(st.log);
    try testing.expectEqual(@as(usize, 0), st.log.len);
}

// ── fuzz: every decoder is total over arbitrary bytes ───────────────────────
//
// These could not have been landed before the fix: each one fails on its first
// input against the old decoders (verified by reverting the guards — see
// SPEC.md §"Malformed messages").
//
// ⛔ All five used to open with `smith.bytes(&buf)` followed by a ranged length
// draw. `bytes` copies `min(buf.len, in.len)` octets and a ranged draw then
// reads EIGHT more as a little-endian u64, returning the range minimum when
// fewer remain — so `len` was 0 for every input a corpus can carry and every
// decoder here was handed an EMPTY slice with the frame sitting unread in
// `buf`. The paragraph that used to stand here said "`smith.bytes` + a length
// draw covers both the short-input and the hostile-field-value cases, and the
// buffers are sized past `max_wire` so a well-formed header with a lying count
// is reachable". None of that was happening: only the shortest short-input case
// ran, and the lying-count frame — the out-of-bounds write these guards exist
// for — was never once built. One `smith.slice(&buf)` draw reads the corpus
// entry's own length header and hands the bytes over intact.

/// `testkit.fuzz.seedHex`, aliased so the corpora below read as the wire frames
/// they are — this module's encoding is little-endian fixed fields, which hex
/// shows and an escaped byte string hides. A corpus entry is not the frame: the
/// length draw reads a little-endian `u32` first, so a raw payload would arrive
/// minus its own first four octets, which here means minus the tag and half the
/// term. `testkit/src/fuzz.zig` carries the other two hazards.
const testkit = @import("testkit");
const seed = testkit.fuzz.seedHex;

/// Payload first octets, in the format the length draw reads. `tagOf` reads
/// exactly one byte, so the corpus is the four defined tags, the boundary
/// values either side of them, and the empty payload.
const tag_seeds = [_][]const u8{
    seed("00"), // request_vote_req
    seed("01"), // request_vote_resp
    seed("02"), // append_entries_req
    seed("03"), // append_entries_resp
    seed("04"), // one past the last defined tag: InvalidEncoding
    seed("ff"), // the high end
    seed("0000000000000000"), // a defined tag with a full buffer behind it
    seed("03ffffffffffffff"), // the last defined tag, likewise
    seed(""), // the empty payload: Truncated, and what the collapsed harness ran
};

const fz = @import("fuzz_test.zig");
const TagMark = fz.Marker(enum { ok, refused });

test "fuzz: tagOf never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzTagOfSmith, .{ .corpus = &tag_seeds });
}

test "fuzz driver: RAFT_FUZZ (tag)" {
    try fz.fuzz_driver.run(fuzzTagOf, .{ .prefix = "RAFT_FUZZ", .name = "raft-tag" });
}

test "fuzz harness: tag, 500 seeds, reaches every outcome" {
    try TagMark.reach(fuzzTagOf, "raft-tag", 500);
}

fn fuzzTagOfSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzTagOf(std.testing.Smith, smith, testing.allocator);
}

fn fuzzTagOf(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const entries: []const []const u8 = &tag_seeds;
    var buf: [8]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, entries);
    _ = tagOf(buf[0..len]) catch {
        TagMark.mark(.refused);
        return;
    };
    TagMark.mark(.ok);
}

/// Log entries, in the format the length draw reads: `term(8) kind(1)
/// command(8)`, little-endian.
const log_entry_seeds = [_][]const u8{
    seed("0100000000000000" ++ "00" ++ "2a00000000000000"), // term 1, kind 0, command 42
    seed("0000000000000000" ++ "01" ++ "0000000000000000"), // the other defined kind
    seed("ffffffffffffffff" ++ "00" ++ "ffffffffffffffff"), // the u64 extremes in both fields
    seed("0100000000000000" ++ "02" ++ "0000000000000000"), // the third defined kind, `config`
    seed("0100000000000000" ++ "03" ++ "0000000000000000"), // ⭐ kind 3: one past the last defined `EntryKind`, which `@enumFromInt` would panic on
    seed("0100000000000000" ++ "ff" ++ "0000000000000000"), // the high end of the kind octet
    seed("0100000000000000" ++ "00" ++ "2a000000000000"), // one octet short of `wire_len`
    seed("0100000000000000" ++ "00" ++ "2a00000000000000" ++ "ff"), // one octet past it: the tail is ignored
    seed("00"), // a single octet
    seed(""), // empty: what the collapsed harness ran
};

const LogEntryMark = fz.Marker(enum { ok, refused });

test "fuzz: LogEntry.decode never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzLogEntrySmith, .{ .corpus = &log_entry_seeds });
}

test "fuzz driver: RAFT_FUZZ (log-entry)" {
    try fz.fuzz_driver.run(fuzzLogEntry, .{ .prefix = "RAFT_FUZZ", .name = "raft-log-entry" });
}

test "fuzz harness: log-entry, 500 seeds, reaches every outcome" {
    try LogEntryMark.reach(fuzzLogEntry, "raft-log-entry", 500);
}

fn fuzzLogEntrySmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzLogEntry(std.testing.Smith, smith, testing.allocator);
}

fn fuzzLogEntry(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const entries: []const []const u8 = &log_entry_seeds;
    var buf: [LogEntry.wire_len * 2]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, entries);
    _ = LogEntry.decode(buf[0..len]) catch {
        LogEntryMark.mark(.refused);
        return;
    };
    LogEntryMark.mark(.ok);
}

/// RequestVote frames, in the format the length draw reads. Both decoders see
/// the same bytes, which is why a `RequestVoteResp` frame is also a truncated
/// `RequestVoteReq` and both are worth having in one corpus.
const request_vote_seeds = [_][]const u8{
    seed("00" ++ "0100000000000000" ++ "07000000" ++ "0300000000000000" ++ "0100000000000000"), // a full RequestVoteReq: term 1, candidate 7
    seed("00" ++ "ffffffffffffffff" ++ "ffffffff" ++ "ffffffffffffffff" ++ "ffffffffffffffff"), // every field at its maximum
    seed("01" ++ "0100000000000000" ++ "01"), // a RequestVoteResp granting the vote
    seed("01" ++ "0100000000000000" ++ "00"), // one refusing it
    seed("01" ++ "0100000000000000" ++ "ff"), // ⭐ a bool octet that is neither 0 nor 1
    seed("00" ++ "0100000000000000" ++ "07000000" ++ "0300000000000000" ++ "01000000000000"), // one octet short of `RequestVoteReq.wire_len`
    seed("01" ++ "0100000000000000"), // one octet short of `RequestVoteResp.wire_len`
    seed("02" ++ "0100000000000000" ++ "07000000" ++ "0300000000000000" ++ "0100000000000000"), // the right shape under the WRONG tag
    seed("00"), // the tag alone
    seed(""), // empty: what the collapsed harness ran
};

const VoteMark = fz.Marker(enum { req, resp, refused });

test "fuzz: RequestVote req/resp decode never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzRequestVoteSmith, .{ .corpus = &request_vote_seeds });
}

test "fuzz driver: RAFT_FUZZ (request-vote)" {
    try fz.fuzz_driver.run(fuzzRequestVote, .{ .prefix = "RAFT_FUZZ", .name = "raft-request-vote" });
}

test "fuzz harness: request-vote, 500 seeds, reaches every outcome" {
    try VoteMark.reach(fuzzRequestVote, "raft-request-vote", 500);
}

fn fuzzRequestVoteSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzRequestVote(std.testing.Smith, smith, testing.allocator);
}

fn fuzzRequestVote(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const entries: []const []const u8 = &request_vote_seeds;
    var buf: [RequestVoteReq.wire_len * 2]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, entries);
    if (RequestVoteReq.decode(buf[0..len])) |_| VoteMark.mark(.req) else |_| VoteMark.mark(.refused);
    if (RequestVoteResp.decode(buf[0..len])) |_| VoteMark.mark(.resp) else |_| VoteMark.mark(.refused);
}

/// AppendEntries frames. The header is `tag(1) term(8) leader(4) prevIdx(8)
/// prevTerm(8) leaderCommit(8) count(2)` = 39 octets, then `count` entries of
/// 17.
///
/// ⭐ The lying-count frames are the reason this target exists — a `count` the
/// payload cannot back is the out-of-bounds write the guards were added for —
/// and the collapsed draw meant not one of them had ever been built.
const append_entries_seeds = [_][]const u8{
    seed("02" ++ "0100000000000000" ++ "07000000" ++ "0300000000000000" ++ "0100000000000000" ++ "0200000000000000" ++ "0000"), // a heartbeat: a header with no entries
    seed("02" ++ "0100000000000000" ++ "07000000" ++ "0300000000000000" ++ "0100000000000000" ++ "0200000000000000" ++ "0100" ++
        "0400000000000000" ++ "00" ++ "2a00000000000000"), // one entry
    seed("02" ++ "0100000000000000" ++ "07000000" ++ "0300000000000000" ++ "0100000000000000" ++ "0200000000000000" ++ "0200" ++
        "0400000000000000" ++ "00" ++ "2a00000000000000" ++
        "0500000000000000" ++ "01" ++ "2b00000000000000"), // two entries, both kinds
    seed("02" ++ "0100000000000000" ++ "07000000" ++ "0300000000000000" ++ "0100000000000000" ++ "0200000000000000" ++ "0800" ++
        strRepeat(("0400000000000000" ++ "00" ++ "2a00000000000000"), 8)), // the full batch: `max_entries_per_msg`
    seed("02" ++ "0100000000000000" ++ "07000000" ++ "0300000000000000" ++ "0100000000000000" ++ "0200000000000000" ++ "0900"), // ⭐ a count of 9: one past `max_entries_per_msg`, with no entries behind it
    seed("02" ++ "0100000000000000" ++ "07000000" ++ "0300000000000000" ++ "0100000000000000" ++ "0200000000000000" ++ "ffff"), // ⭐ a count of 65535
    seed("02" ++ "0100000000000000" ++ "07000000" ++ "0300000000000000" ++ "0100000000000000" ++ "0200000000000000" ++ "0800" ++
        strRepeat(("0400000000000000" ++ "00" ++ "2a00000000000000"), 3)), // ⭐ a count of 8 with only 3 entries behind it: the lying count
    seed("02" ++ "0100000000000000" ++ "07000000" ++ "0300000000000000" ++ "0100000000000000" ++ "0200000000000000" ++ "0100" ++
        "0400000000000000" ++ "03" ++ "2a00000000000000"), // an entry with an UNDEFINED kind inside a well-formed batch
    seed("02" ++ "0100000000000000" ++ "07000000" ++ "0300000000000000" ++ "0100000000000000" ++ "0200000000"), // truncated inside the header
    seed("03" ++ "0100000000000000" ++ "01" ++ "0500000000000000"), // an AppendEntriesResp: success, match index 5
    seed("03" ++ "0100000000000000" ++ "00" ++ "0000000000000000"), // one reporting failure
    seed("03" ++ "0100000000000000" ++ "ff" ++ "0000000000000000"), // ⭐ a bool octet that is neither 0 nor 1
    seed("03" ++ "0100000000000000" ++ "01"), // one octet short of `AppendEntriesResp.wire_len`
    seed("02"), // the tag alone
    seed(""), // empty: what the collapsed harness ran
};

const AppendMark = fz.Marker(enum { req, with_entries, resp, refused });

test "fuzz: AppendEntries req/resp decode never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzAppendEntriesSmith, .{ .corpus = &append_entries_seeds });
}

test "fuzz driver: RAFT_FUZZ (append-entries)" {
    try fz.fuzz_driver.run(fuzzAppendEntries, .{ .prefix = "RAFT_FUZZ", .name = "raft-append-entries" });
}

test "fuzz harness: append-entries, 500 seeds, reaches every outcome" {
    try AppendMark.reach(fuzzAppendEntries, "raft-append-entries", 500);
}

fn fuzzAppendEntriesSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzAppendEntries(std.testing.Smith, smith, testing.allocator);
}

fn fuzzAppendEntries(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const entries: []const []const u8 = &append_entries_seeds;
    // Wider than `max_wire` so a full header plus a lying entry count — the
    // out-of-bounds-write case — is inside the drawn range.
    var buf: [AppendEntriesReq.max_wire + 16]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, entries);

    var scratch: [max_entries_per_msg]LogEntry = undefined;
    if (AppendEntriesReq.decode(buf[0..len], &scratch)) |req| {
        // A successful decode must have produced a slice that really is backed
        // by `scratch` — the property the old assert was standing in for.
        std.debug.assert(req.entries.len <= max_entries_per_msg);
        for (req.entries) |e| std.mem.doNotOptimizeAway(e.term);
        AppendMark.mark(.req);
        if (req.entries.len != 0) AppendMark.mark(.with_entries);
    } else |_| AppendMark.mark(.refused);
    if (AppendEntriesResp.decode(buf[0..len])) |_| AppendMark.mark(.resp) else |_| AppendMark.mark(.refused);
}

/// Persistent-state images: `currentTerm(8) votedFor(4) logLen(4)` then
/// `logLen` entries of 17.
///
/// ⭐ The over-large counts are quoted from this module's own regression test
/// ("PersistentState.deserialize: a lying entry count is refused before any
/// allocation"): 1 000 000 entries used to allocate 24 MB and then read past the
/// buffer, and 0xFFFFFFFF demanded ~103 GB. That test drives `deserialize`
/// directly; the fuzz harness had never carried either frame, because its
/// drawn length was 0.
const persistent_state_seeds = [_][]const u8{
    seed("0100000000000000" ++ "07000000" ++ "00000000"), // term 1, voted for 7, an empty log
    seed("0000000000000000" ++ "ffffffff" ++ "00000000"), // `no_vote`
    seed("0100000000000000" ++ "07000000" ++ "01000000" ++ "0400000000000000" ++ "00" ++ "2a00000000000000"), // one log entry
    seed("0100000000000000" ++ "07000000" ++ "04000000" ++
        strRepeat(("0400000000000000" ++ "00" ++ "2a00000000000000"), 4)), // four entries: the buffer's full width
    seed("0100000000000000" ++ "07000000" ++ "40420f00"), // ⭐ 1 000 000 entries: the 24 MB over-allocation
    seed("0100000000000000" ++ "07000000" ++ "ffffffff"), // ⭐ 0xFFFFFFFF entries: ~103 GB demanded
    seed("0100000000000000" ++ "07000000" ++ "02000000" ++ "0400000000000000" ++ "00" ++ "2a00000000000000"), // ⭐ a count of 2 with one entry behind it
    seed("0100000000000000" ++ "07000000" ++ "01000000" ++ "0400000000000000" ++ "03" ++ "2a00000000000000"), // an UNDEFINED entry kind inside a valid image
    seed("0100000000000000" ++ "07000000"), // the header one field short
    seed("0000000000000000000000000000"), // 14 octets: one short of the header
    seed(""), // empty: what the collapsed harness ran
};

const PersistMark = fz.Marker(enum { ok, log_nonempty, refused });

test "fuzz: PersistentState.deserialize never panics or over-allocates" {
    try testing.fuzz({}, fuzzPersistentStateSmith, .{ .corpus = &persistent_state_seeds });
}

test "fuzz driver: RAFT_FUZZ (persistent)" {
    try fz.fuzz_driver.run(fuzzPersistentState, .{ .prefix = "RAFT_FUZZ", .name = "raft-persistent" });
}

test "fuzz harness: persistent, 500 seeds, reaches every outcome" {
    try PersistMark.reach(fuzzPersistentState, "raft-persistent", 500);
}

fn fuzzPersistentStateSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzPersistentState(std.testing.Smith, smith, testing.allocator);
}

fn fuzzPersistentState(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const entries: []const []const u8 = &persistent_state_seeds;
    var buf: [PersistentState.header_len + 4 * LogEntry.wire_len]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, entries);

    // The testing allocator is the guard against the unbounded-count bug: a
    // count the buffer cannot back must be rejected BEFORE `alloc`, so this
    // never asks for more than `buf` could possibly describe.
    const st = PersistentState.deserialize(gpa, buf[0..len]) catch {
        PersistMark.mark(.refused);
        return;
    };
    defer gpa.free(st.log);
    std.debug.assert(st.log.len * LogEntry.wire_len <= buf.len);
    PersistMark.mark(.ok);
    if (st.log.len != 0) PersistMark.mark(.log_nonempty);
}

test "corpus: every raft seed reaches its decoder, and what each accepted is pinned" {
    // ⭐ One guard for all five targets, because they share one failure and one
    // measurement. `tagOf` is the only one where acceptance is discriminating
    // on its own; for the rest the pinned second number is what the decode
    // PRODUCED — entries walked, log entries deserialized — because a
    // header-only frame is a perfectly legal AppendEntries heartbeat and a
    // zero-length log is a perfectly legal persistent state. A corpus of those
    // would score full marks on "accepted" while never entering the entry loop,
    // which is where the out-of-bounds write these guards exist for lives.
    //
    // Measured — every counter below was 0 before the draws were
    // fixed, because every decoder saw `""`: `tagOf` refuses the empty payload,
    // and so does every other decoder here. After: 9/9/10/15/11 seeds non-empty
    // (minus the one deliberately empty seed in each corpus), 6 tags, 5 log
    // entries, 2 RequestVoteReq and 6 RequestVoteResp, 4 AppendEntriesReq
    // carrying 11 entries and 12 AppendEntriesResp, 4 persistent-state images
    // carrying 5 log entries.
    var tag_nonempty: usize = 0;
    var tags: usize = 0;
    for (tag_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [8]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) tag_nonempty += 1;
        if (tagOf(buf[0..len])) |_| tags += 1 else |_| {}
    }
    try testing.expectEqual(tag_seeds.len - 1, tag_nonempty);
    try testing.expectEqual(@as(usize, 6), tags);

    var entry_nonempty: usize = 0;
    var entries: usize = 0;
    for (log_entry_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [LogEntry.wire_len * 2]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) entry_nonempty += 1;
        if (LogEntry.decode(buf[0..len])) |_| entries += 1 else |_| {}
    }
    try testing.expectEqual(log_entry_seeds.len - 1, entry_nonempty);
    try testing.expectEqual(@as(usize, 5), entries);

    var rv_nonempty: usize = 0;
    var rv_reqs: usize = 0;
    var rv_resps: usize = 0;
    for (request_vote_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [RequestVoteReq.wire_len * 2]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) rv_nonempty += 1;
        if (RequestVoteReq.decode(buf[0..len])) |_| rv_reqs += 1 else |_| {}
        if (RequestVoteResp.decode(buf[0..len])) |_| {
            rv_resps += 1;
            try testing.expect(buf[9] <= 1); // the bool octet rule
        } else |_| {}
    }
    try testing.expectEqual(request_vote_seeds.len - 1, rv_nonempty);
    try testing.expectEqual(@as(usize, 2), rv_reqs);
    // 6 before the bool octet had to be 0 or 1 (2026-12-16): four of the six had another octet.
    try testing.expectEqual(@as(usize, 2), rv_resps);

    var ae_nonempty: usize = 0;
    var ae_reqs: usize = 0;
    var ae_entries_walked: usize = 0;
    var ae_resps: usize = 0;
    for (append_entries_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [AppendEntriesReq.max_wire + 16]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) ae_nonempty += 1;
        var scratch: [max_entries_per_msg]LogEntry = undefined;
        if (AppendEntriesReq.decode(buf[0..len], &scratch)) |req| {
            ae_reqs += 1;
            ae_entries_walked += req.entries.len;
        } else |_| {}
        if (AppendEntriesResp.decode(buf[0..len])) |_| {
            ae_resps += 1;
            try testing.expect(buf[9] <= 1); // the bool octet rule
        } else |_| {}
    }
    try testing.expectEqual(append_entries_seeds.len - 1, ae_nonempty);
    try testing.expectEqual(@as(usize, 4), ae_reqs);
    // The number a heartbeat-only corpus cannot produce.
    try testing.expectEqual(@as(usize, 11), ae_entries_walked);
    // 12 before the bool octet had to be 0 or 1 (2026-12-16); the other ten had another octet.
    try testing.expectEqual(@as(usize, 2), ae_resps);

    var ps_nonempty: usize = 0;
    var ps_images: usize = 0;
    var ps_entries: usize = 0;
    for (persistent_state_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [PersistentState.header_len + 4 * LogEntry.wire_len]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) ps_nonempty += 1;
        const st = PersistentState.deserialize(testing.allocator, buf[0..len]) catch continue;
        defer testing.allocator.free(st.log);
        ps_images += 1;
        ps_entries += st.log.len;
    }
    try testing.expectEqual(persistent_state_seeds.len - 1, ps_nonempty);
    try testing.expectEqual(@as(usize, 4), ps_images);
    // Likewise: an empty log is a legal image, so this is the reach number.
    try testing.expectEqual(@as(usize, 5), ps_entries);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "RequestVoteResp and AppendEntriesResp: a bool octet is 0 or 1, anything else is InvalidEncoding" {
    var v: [RequestVoteResp.wire_len]u8 = undefined;
    (RequestVoteResp{ .term = 3, .vote_granted = true }).encode(&v);
    var m: [AppendEntriesResp.wire_len]u8 = undefined;
    (AppendEntriesResp{ .term = 3, .success = true, .match_index = 7 }).encode(&m);
    for ([_]struct { u8, ?bool }{ .{ 0, false }, .{ 1, true }, .{ 2, null }, .{ 0xff, null } }) |c| {
        v[9] = c[0];
        m[9] = c[0];
        if (c[1]) |want| {
            try testing.expectEqual(want, (try RequestVoteResp.decode(&v)).vote_granted);
            try testing.expectEqual(want, (try AppendEntriesResp.decode(&m)).success);
        } else {
            try testing.expectError(error.InvalidEncoding, RequestVoteResp.decode(&v));
            try testing.expectError(error.InvalidEncoding, AppendEntriesResp.decode(&m));
        }
    }
}
