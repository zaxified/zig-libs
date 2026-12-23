// SPDX-License-Identifier: MIT

//! node — one Raft server as a pure state machine: no sockets, no clock, no
//! threads, no disk. The caller owns all four and drives the node with three
//! inputs and one output:
//!
//!   tick()            one unit of the caller's clock (elections, heartbeats)
//!   step(message)     a message from a peer (or `stepBytes` for raw frames)
//!   propose(bytes)    a client command, on the leader
//!   ready() / advance()   what to persist, send and apply — in that order
//!
//! ```
//! while (node.hasReady()) {
//!     const rd = node.ready();
//!     // 1. make rd.hard_state, rd.truncate_after and rd.entries DURABLE
//!     // 2. send rd.messages
//!     // 3. apply rd.committed to the state machine, in order
//!     node.advance();
//! }
//! ```
//!
//! The order is the one Figure 2 requires ("respond to RPCs only after
//! updating stable storage"): a vote or an acknowledgement that leaves the
//! machine before the state it promises is on disk can elect two leaders or
//! lose a committed entry after a crash. The node enforces the half it can see:
//! the leader counts its OWN log toward a commit majority only up to what an
//! `advance` has confirmed persisted, never up to what it merely appended.
//!
//! Every consensus DECISION is the kernel's (`safety.zig`): the vote grant, the
//! AppendEntries consistency check and conflict-only truncation, the Figure-8
//! commit rule, term observation. This file is the plumbing the model-check
//! used to own moved to where a deployment can reach it: `server.RaftServer`
//! now runs N of these inside `netsim`, so the fuzzed fault sweep checks
//! exactly the code a consumer runs.
//!
//! Structural fixes that came with the move. Elections are tick-driven: every
//! non-leader counts toward its timeout on every tick, so "a step-down forgot
//! to re-arm the election timer" — the liveness bug the netsim plumbing had
//! twice — has no place to live. A term never passes `types.max_term`: the
//! decoders refuse anything above it and a node at it stops campaigning instead
//! of incrementing into an overflow. An AppendEntries response claiming more
//! log than the leader has is dropped and counted, never clamped (`server.zig`
//! has the reasoning).
//!
//! Opt-in election hardening (both off by default, as in etcd/raft):
//! `Config.pre_vote` (Raft thesis §9.6 — a node asks whether it COULD win
//! before it bumps its term) and `Config.check_quorum` (a leader that has not
//! heard from a quorum for an election timeout steps down, and a follower
//! that heard from a leader within one ignores higher-term vote requests).
//!
//! Leadership transfer (Raft thesis §3.10; etcd/raft `MsgTransferLeader` /
//! `MsgTimeoutNow`): `transferLeadership(target)` on the leader stops new
//! proposals, brings the target's log up to date and tells it to campaign at
//! once; abandoned after one election timeout.
//!
//! Linearizable reads (thesis §6.4; etcd/raft `ReadIndex`): `readIndex(ctx)`.
//!
//! Membership changes (thesis §4; etcd/raft `ConfChange`/`ConfChangeV2`,
//! hashicorp/raft `AddVoter`/`AddNonvoter`/`RemoveServer`):
//! `proposeConfChange` — one voter at a time as a single-server change, more
//! at once through joint consensus (§6) that the leader leaves by itself; a
//! configuration takes effect on every server as soon as it is in its log.
//!
//! Log compaction (§7): `compact(index, data)` replaces the log up to an
//! applied index by the caller's state-machine image; a follower the leader
//! can no longer catch up from its log is sent that snapshot
//! (InstallSnapshot) and reports it in `Ready.snapshot`. The log after the
//! snapshot lives in memory, and so does every entry's data.

const std = @import("std");
const types = @import("types.zig");
const log_mod = @import("log.zig");
const safety = @import("safety.zig");
const message = @import("message.zig");

const Allocator = std.mem.Allocator;
const Term = types.Term;
const LogIndex = types.LogIndex;
const NodeId = types.NodeId;
const EntryKind = types.EntryKind;
const LogEntry = types.LogEntry;
const Log = log_mod.Log;
const no_vote = types.no_vote;

pub const Entry = message.Entry;
pub const Message = message.Message;
pub const Membership = message.Membership;

/// The most server ids a node can track (`Config.max_servers`): the bound
/// that lets a snapshot's membership be checked without an allocator.
pub const max_servers_limit: u32 = message.max_conf_ids / 2;

/// One change of a membership change (`Node.proposeConfChange`; etcd/raft
/// `ConfChangeSingle`).
pub const ConfChange = union(enum) {
    /// Make `id` a voter (a learner is promoted).
    add_voter: NodeId,
    /// Make `id` a learner: it replicates the log without voting (etcd/raft
    /// `ConfChangeAddLearnerNode`, hashicorp/raft `AddNonvoter`). A voter is
    /// demoted — only as a single-server change, not inside joint consensus.
    add_learner: NodeId,
    /// Remove `id` (voter or learner); a non-member is a no-op (etcd/raft).
    remove: NodeId,
};

/// A snapshot (§7): the state machine's image after applying every entry up
/// to `index`, the term of that entry, and the membership in force there.
pub const Snapshot = struct {
    index: LogIndex,
    term: Term,
    /// `Membership.encode`d.
    conf: []const u8,
    /// The caller's state-machine image.
    data: []const u8,
};

/// `pre_candidate`: polling peers with PreVote before an election
/// (`Config.pre_vote`; etcd/raft's `StatePreCandidate`) — its term and vote
/// are still those of the follower it was.
pub const Role = enum { follower, pre_candidate, candidate, leader };

pub const Config = struct {
    /// This server. Until the log or a snapshot holds a membership, the
    /// voters are `0 .. cluster_size - 1` (the bootstrap membership); every
    /// server of the cluster must be given the same `cluster_size`. A server
    /// joining later is started with the same value and learns the real
    /// membership from its leader.
    id: NodeId,
    cluster_size: u32,
    /// Server ids are `0 .. max(cluster_size, max_servers) - 1`; a membership
    /// change can add any of them. 0 = `cluster_size` (no server can be
    /// added). At most `max_servers_limit`. Per-peer state is kept for every
    /// id, so this sizes the node's memory.
    max_servers: u32 = 0,
    /// A follower or candidate that hears nothing for this many ticks starts
    /// an election. The actual timeout is redrawn on every reset, uniformly
    /// from `[election_ticks, election_ticks + election_jitter_ticks)`.
    election_ticks: u32 = 10,
    /// Randomization against split votes (§5.2). 0 makes the timeout exact —
    /// for a deterministic simulation that de-synchronizes servers some other
    /// way; a deployment wants it near `election_ticks`.
    election_jitter_ticks: u32 = 10,
    /// A leader sends AppendEntries (a heartbeat if it has nothing new) at
    /// least this often. Must be well under `election_ticks`.
    heartbeat_ticks: u32 = 1,
    /// Entries per AppendEntries, and the most `stepBytes` will decode — so
    /// every server must agree on it.
    max_append_entries: u32 = 64,
    /// Byte cap per AppendEntries: the sum over its entries of
    /// `message.Message.entry_header_len + data.len` (the frame minus its
    /// fixed header — `maxFrameLen` is the whole frame). The leader batches up
    /// to it (and to `max_append_entries`); a follower drops and counts an
    /// AppendEntries above it before allocating anything for its entries;
    /// `propose` refuses an entry that could not fit in one. Every server must
    /// agree on it. etcd/raft's `MaxSizePerMsg`; the default is the etcd
    /// server's (1 MiB). A log holding an entry larger than this (restored
    /// from a node with a larger cap) cannot be replicated until it is raised.
    max_append_bytes: u32 = 1 << 20,
    /// Unacknowledged AppendEntries that carry entries, per follower (empty
    /// ones — heartbeats — are not counted). When a follower's window is full
    /// the leader sends it heartbeats only, until an acknowledgement frees a
    /// slot: a success frees every message it covers, a success that covers
    /// none of them frees the oldest (a lost message must not wedge the
    /// window — etcd frees one on a heartbeat response), a rejection empties
    /// it. Bounds what a slow or dead follower can pile up in the transport.
    /// etcd/raft's `MaxInflightMsgs`; the default is the etcd server's
    /// (4096 / 8 = 512). Must be > 0.
    max_inflight_msgs: u32 = 512,
    /// The same window in bytes (entry bytes as in `max_append_bytes`); 0 =
    /// no byte bound (etcd/raft's `MaxInflightBytes`, also 0 by default).
    /// When non-zero it must be >= `max_append_bytes`.
    max_inflight_bytes: u64 = 0,
    /// PreVote (Raft thesis §9.6; etcd/raft `Config.PreVote`, hashicorp/raft
    /// on unless `PreVoteDisabled`). On an election timeout the node first
    /// becomes a `pre_candidate` and asks every peer whether it WOULD vote for
    /// it in term + 1, without changing its own term or vote; only a majority
    /// of yeses starts the real election. A peer says yes only if the
    /// candidate's log is up to date (§5.4.1) and the peer has not heard from
    /// a live leader within its own `election_ticks`. So a node cut off from
    /// the cluster cannot inflate its term, and on rejoining cannot depose a
    /// healthy leader. Off by default (etcd/raft's default; existing clusters
    /// behave as before). Every server answers pre-votes whatever its own
    /// setting, but servers whose decoder predates the PreVote tags drop
    /// them — upgrade every server before switching it on.
    pre_vote: bool = false,
    /// CheckQuorum (etcd/raft `Config.CheckQuorum`; hashicorp/raft's leader
    /// lease, always on there). A leader that has not had an AppendEntries
    /// response from a majority (itself included) during the last
    /// `election_ticks` ticks steps down to follower in the same term — so a
    /// leader cut off into a minority stops acting as one. And a follower
    /// that heard from a leader within `election_ticks` (the "lease") ignores
    /// a RequestVote or PreVote carrying a higher term, without adopting that
    /// term or replying. Off by default (etcd/raft's default).
    check_quorum: bool = false,
    /// Lease-based linearizable reads (etcd/raft `ReadOnlyLeaseBased`):
    /// `readIndex` is answered at once from the leader's lease instead of
    /// after a round of probes. Safe only while clocks drift less than the
    /// election timeout (the lease is `check_quorum`'s: followers ignore
    /// higher-term votes for `election_ticks` after hearing the leader, and
    /// the leader steps down after `election_ticks` without a quorum), so it
    /// needs `check_quorum` (else `InvalidConfig`). Off: every read costs a
    /// quorum round trip (`ReadOnlySafe`, the default there too).
    read_lease: bool = false,
    /// Seeds the election-timeout jitter. Give every server a different one
    /// (two servers with the same seed time out in lockstep).
    seed: u64,
};

/// The durable part of Figure 2's state besides the log.
pub const HardState = struct {
    term: Term = 0,
    voted_for: NodeId = no_vote,
};

/// What `init` restarts from: what the caller persisted out of earlier
/// `Ready`s.
pub const Restore = struct {
    hard_state: HardState = .{},
    /// The latest persisted snapshot (a `Ready.snapshot`, or what the caller
    /// saved at a `compact`), or null. Copied.
    snapshot: ?Snapshot = null,
    /// The persisted log, dense from index 1 — or from `snapshot.index + 1`
    /// when there is a snapshot (entries it covers must be left out). Copied.
    entries: []const Entry = &.{},
    /// Entries the caller's state machine already holds durably (0 when it
    /// is rebuilt from the log on every start). They are known committed —
    /// they were only ever handed out as committed — and are not re-delivered.
    /// A snapshot counts as applied: the caller restores its state machine
    /// from it.
    applied: LogIndex = 0,
};

/// One batch of work. Everything it points to is owned by the node and stays
/// valid until `advance`; the caller must not call `tick`, `step`,
/// `stepBytes` or `propose` in between.
///
/// Persist in field order — `hard_state`, then `truncate_after`, then
/// `entries` — and make all three durable before sending a message. The order
/// matters for a crash in the middle: an entry is never newer than the term on
/// disk, which `init` checks (`error.InvalidRestore`); entries written before
/// the term that admitted them would leave a disk `init` refuses.
pub const Ready = struct {
    /// Non-null when term or vote changed: persist it.
    hard_state: ?HardState,
    /// Non-null when the leader sent a snapshot this node installed (§7):
    /// persist it in place of the WHOLE persisted log (every persisted entry
    /// is deleted; `entries` below continue after `snapshot.index`), and load
    /// the state machine from `snapshot.data` before applying `committed`.
    snapshot: ?Snapshot,
    /// Non-null when entries the caller may already have persisted were
    /// overwritten by a new leader: delete every persisted entry with an index
    /// above this, BEFORE writing `entries`.
    truncate_after: ?LogIndex,
    /// New log entries to persist, contiguous, starting right after the
    /// persisted log (after truncation).
    entries: []const Entry,
    /// To send once the above is durable. `data` slices are node-owned copies.
    messages: []const Message,
    /// Committed entries to apply, in index order, each exactly once (per
    /// `init`). May include entries from `entries` above, which is why those
    /// must be persisted first.
    committed: []const Entry,
    /// Reads `readIndex` has confirmed: the leader was still the leader
    /// after the read was asked for. Serve `ctx` once `applied` has reached
    /// `index` (the entries of this and earlier `committed` slices, applied):
    /// the state machine then holds everything that was committed when the
    /// read began.
    read_states: []const ReadState,
};

/// A confirmed read (`Node.readIndex`, `Ready.read_states`).
pub const ReadState = struct {
    /// The caller's token, as passed to `readIndex`.
    ctx: u64,
    /// Serve the read once this index has been applied.
    index: LogIndex,
};

/// A deliberately wrong rule, for the positive-control tests only: the
/// model-check must catch each one. `.none` everywhere else.
pub const InjectedBug = enum {
    none,
    /// §5.3's conflict rule replaced by "truncate everything after
    /// prevLogIndex, then append the whole batch".
    naive_truncation,
    /// §5.4.1 with the term-first clause dropped: "up to date" iff at least
    /// as long.
    index_only_up_to_date,
    /// An election timeout never starts a campaign: the cluster cannot elect
    /// a leader. A liveness defect, for the bounded-liveness analysis.
    never_campaign,
    /// `readIndex` is answered from the leader's commit index with no quorum
    /// round and no lease: a stale leader serves stale reads.
    unconfirmed_reads,
    /// Joint consensus counts only the incoming configuration (C_new): the
    /// "one majority is enough" rule §6 exists to forbid.
    joint_incoming_only,
};

pub const InitError = error{ InvalidConfig, InvalidRestore } || Allocator.Error;
/// `ProposalDropped`: a leadership transfer is under way (etcd/raft's
/// `ErrProposalDropped`; hashicorp/raft's `ErrLeadershipTransferInProgress`).
pub const ProposeError = error{ NotLeader, EntryTooLarge, ProposalDropped } || Allocator.Error;
/// `InvalidTarget`: the target is not a server of this cluster.
pub const TransferError = error{ NotLeader, InvalidTarget } || Allocator.Error;
/// `NotLeader`: ask the leader (`Node.leader`), as with `propose`.
pub const ReadError = error{NotLeader} || Allocator.Error;
/// `ConfChangePending`: an earlier change is not committed yet, the leader
/// is still in joint consensus, or no entry of its term has committed (thesis
/// §4.1: one change at a time, and a new leader commits its no-op first —
/// etcd/raft drops such a proposal, hashicorp/raft refuses it).
/// `InvalidConfChange`: an id outside `max_servers`, no voter left, no change
/// listed, or a voter demoted to learner inside joint consensus.
pub const ConfChangeError = error{ NotLeader, ProposalDropped, ConfChangePending, InvalidConfChange, EntryTooLarge } || Allocator.Error;
/// `Compacted`: the log is already compacted to `index` or past it (etcd/raft
/// `ErrSnapOutOfDate`). `NotApplied`: `index` is above what the caller has
/// applied — a snapshot must be of the state machine as it is.
/// `SnapshotTooLarge`: the image is longer than `max_snapshot_len`.
pub const CompactError = error{ Compacted, NotApplied, SnapshotTooLarge } || Allocator.Error;

/// Longest snapshot image: InstallSnapshot carries its length as a `u32`.
/// `compact` refuses a longer one, `Node.init` a restored one.
pub const max_snapshot_len: usize = std.math.maxInt(u32);

/// Upper bound on any `propose` payload: the wire carries an entry's length
/// as a `u32`. The effective bound is lower — `Config.max_append_bytes` minus
/// `message.Message.entry_header_len`.
pub const max_entry_len: usize = std.math.maxInt(u32);

/// A 64-bit fingerprint of an entry — its position, term, kind and bytes.
/// Stored as each entry's `LogEntry.command`, so the log the kernel and the
/// invariant checkers see compares CONTENT, not just terms: two entries at one
/// index with different bytes have different fingerprints. Not cryptographic;
/// it is a checker key, not an integrity check against a hostile leader.
pub fn fingerprint(e: Entry) u64 {
    var h = std.hash.Wyhash.init(0x7261_6674); // "raft"
    var hdr: [17]u8 = undefined;
    std.mem.writeInt(u64, hdr[0..8], e.index, .little);
    std.mem.writeInt(u64, hdr[8..16], e.term, .little);
    hdr[16] = @backingInt(e.kind);
    h.update(&hdr);
    h.update(e.data);
    return h.final();
}

const PendingRead = struct { ctx: u64, index: LogIndex, seq: u64 };

pub const Node = struct {
    gpa: Allocator,
    cfg: Config,

    // persistent (Figure 2) — durable once an `advance` confirms it
    term: Term = 0,
    voted_for: NodeId = no_vote,
    /// Terms, kinds and fingerprints; `data[i - log.snap_index - 1]` is
    /// index i's bytes.
    log: Log = .{},
    data: std.ArrayList([]u8) = .empty,
    /// The latest snapshot (§7) — `log.snap_index` / `log.snap_term` are its
    /// position — with its membership and image. `snap_conf` is always a
    /// valid membership: the bootstrap one before the first snapshot.
    snap_conf: []u8 = &.{},
    snap_data: []u8 = &.{},

    // membership (thesis §4), the one in force: the newest in the log, else
    // the snapshot's
    /// Per id: a voter of C_new (or of the only configuration).
    voters: []bool,
    /// Per id: a voter of C_old during joint consensus; all false otherwise.
    voters_out: []bool,
    learners: []bool,
    joint: bool = false,
    /// The index of the config entry in force; at or below `log.snap_index`
    /// when it came from the snapshot (or is the bootstrap membership).
    conf_index: LogIndex = 0,
    conf_ids: []NodeId,
    scratch: []bool,

    // volatile
    role: Role = .follower,
    /// The server last seen acting as leader in this term, or `no_vote` —
    /// where to redirect a client.
    leader: NodeId = no_vote,
    commit: LogIndex = 0,
    /// Highest index handed out in `Ready.committed` and confirmed by `advance`.
    applied: LogIndex = 0,
    /// Highest index confirmed persisted (by `advance`, or by `init`).
    stable: LogIndex = 0,

    // leader / candidate bookkeeping, indexed by NodeId
    votes: []bool,
    next: []LogIndex,
    match: []LogIndex,
    /// Per-follower in-flight window (`Config.max_inflight_msgs`): follower
    /// p's ring is `infl_last/infl_size[p * cap ..][0..cap]`, oldest at
    /// `infl_head[p]`. Each slot is one unacknowledged AppendEntries with
    /// entries: the last index it carried and its entry bytes. Between two
    /// resets the last indices never decrease (nextIndex only rises without a
    /// rejection, and a leader's log only grows), so freeing "every message
    /// an ack covers" pops from the front.
    infl_last: []LogIndex,
    infl_size: []u32,
    infl_head: []u32,
    infl_count: []u32,
    infl_bytes: []u64,
    /// CheckQuorum: which followers sent an AppendEntries response since the
    /// leader's last quorum check (etcd/raft `Progress.RecentActive`).
    recent_active: []bool,
    /// ReadIndex (leader only): reads asked for and not yet confirmed, oldest
    /// first. `index == 0`: waiting for this term's no-op to commit (§8), so
    /// no commit index can be promised yet; `seq == 0`: no probe round has
    /// been numbered for it yet.
    reads: std.ArrayList(PendingRead) = .empty,
    /// Confirmed reads for the next `ready`; cleared by `advance`.
    read_out: std.ArrayList(ReadState) = .empty,
    /// The last probe number handed out (probes carry 1 and up).
    read_seq: u64 = 0,
    /// Per peer: the highest probe number it echoed in this leadership.
    read_ack: []u64,
    /// The index of the no-op this leader appended on election: the first
    /// entry of its term. Its commit makes `commit` a valid read index.
    term_start: LogIndex = 0,
    /// The server a leadership transfer is handing over to, or `no_vote`
    /// (etcd/raft's `leadTransferee`). While set, `propose` refuses.
    transferee: NodeId = no_vote,
    /// Per follower: the snapshot index sent to it and not yet acknowledged
    /// (0 = none; etcd/raft's `StateSnapshot`). While set the follower gets
    /// keep-alives only, and the snapshot again after one election timeout.
    snap_pending: []LogIndex,
    snap_age: []u32,

    /// Ticks since this node last heard from a leader or granted a vote; on a
    /// leader, ticks into the current election-timeout period (the quorum
    /// check and the transfer deadline fall at its end).
    election_elapsed: u32 = 0,
    election_timeout: u32 = 0,
    heartbeat_elapsed: u32 = 0,
    prng: std.Random.DefaultPrng,

    // pending output
    hs_dirty: bool = false,
    /// A snapshot was installed since the last `advance` (`Ready.snapshot`).
    snap_out: bool = false,
    /// Lowest index truncated away since the last `advance` that the caller
    /// may already have persisted; null if none.
    truncated: ?LogIndex = null,
    bcast_pending: bool = false,
    msgs: std.ArrayList(Message) = .empty,
    /// Owns the entry arrays and data copies inside `msgs`, and the arrays a
    /// `ready` builds. Reset by `advance`.
    out_arena: std.heap.ArenaAllocator,
    in_ready: bool = false,
    ready_last: LogIndex = 0,
    ready_commit: LogIndex = 0,

    decode_buf: []Entry,
    kernel_buf: std.ArrayList(LogEntry) = .empty,

    /// Inbound messages dropped as malformed or impossible: undecodable
    /// bytes, a sender outside the cluster, an AppendEntries response claiming
    /// more log than this leader has. Raft has no negative acknowledgement, so
    /// a drop is all there is to do — and counting it is what keeps a peer that
    /// only sends garbage (a dead link, as far as quorum goes) visible.
    malformed_dropped: u64 = 0,
    /// Testing only — see `InjectedBug`.
    injected_bug: InjectedBug = .none,

    pub fn init(gpa: Allocator, cfg: Config, restore: Restore) InitError!Node {
        if (cfg.cluster_size == 0 or cfg.id >= idLimit(cfg)) return error.InvalidConfig;
        if (idLimit(cfg) > max_servers_limit) return error.InvalidConfig;
        if (cfg.election_ticks == 0 or cfg.heartbeat_ticks == 0 or cfg.max_append_entries == 0) return error.InvalidConfig;
        if (cfg.heartbeat_ticks >= cfg.election_ticks) return error.InvalidConfig;
        if (cfg.election_jitter_ticks > std.math.maxInt(u32) - cfg.election_ticks) return error.InvalidConfig;
        // A no-op (an empty entry) must fit in one AppendEntries.
        if (cfg.max_append_bytes < message.Message.entry_header_len) return error.InvalidConfig;
        if (cfg.max_inflight_msgs == 0) return error.InvalidConfig;
        if (cfg.read_lease and !cfg.check_quorum) return error.InvalidConfig;
        if (cfg.max_inflight_bytes != 0 and cfg.max_inflight_bytes < cfg.max_append_bytes) return error.InvalidConfig;

        const n = idLimit(cfg);
        var self: Node = .{
            .gpa = gpa,
            .cfg = cfg,
            .term = restore.hard_state.term,
            .voted_for = restore.hard_state.voted_for,
            .votes = &.{},
            .next = &.{},
            .match = &.{},
            .infl_last = &.{},
            .infl_size = &.{},
            .infl_head = &.{},
            .infl_count = &.{},
            .infl_bytes = &.{},
            .recent_active = &.{},
            .read_ack = &.{},
            .voters = &.{},
            .voters_out = &.{},
            .learners = &.{},
            .conf_ids = &.{},
            .scratch = &.{},
            .snap_pending = &.{},
            .snap_age = &.{},
            .prng = .init(cfg.seed),
            .out_arena = .init(gpa),
            .decode_buf = &.{},
        };
        errdefer self.deinit();
        self.conf_ids = try gpa.alloc(NodeId, 2 * @as(usize, n));
        try self.validateRestore(restore);
        self.votes = try gpa.alloc(bool, n);
        self.next = try gpa.alloc(LogIndex, n);
        self.match = try gpa.alloc(LogIndex, n);
        self.decode_buf = try gpa.alloc(Entry, cfg.max_append_entries);
        const ring = std.math.mul(usize, n, cfg.max_inflight_msgs) catch return error.OutOfMemory;
        self.infl_last = try gpa.alloc(LogIndex, ring);
        self.infl_size = try gpa.alloc(u32, ring);
        self.infl_head = try gpa.alloc(u32, n);
        self.infl_count = try gpa.alloc(u32, n);
        self.infl_bytes = try gpa.alloc(u64, n);
        self.recent_active = try gpa.alloc(bool, n);
        @memset(self.recent_active, false);
        self.read_ack = try gpa.alloc(u64, n);
        @memset(self.read_ack, 0);
        @memset(self.infl_head, 0);
        @memset(self.infl_count, 0);
        @memset(self.infl_bytes, 0);
        @memset(self.votes, false);
        @memset(self.next, 1);
        @memset(self.match, 0);
        self.voters = try gpa.alloc(bool, n);
        self.voters_out = try gpa.alloc(bool, n);
        self.learners = try gpa.alloc(bool, n);
        self.scratch = try gpa.alloc(bool, n);
        @memset(self.voters, false);
        @memset(self.voters_out, false);
        @memset(self.learners, false);
        self.snap_pending = try gpa.alloc(LogIndex, n);
        self.snap_age = try gpa.alloc(u32, n);
        @memset(self.snap_pending, 0);
        @memset(self.snap_age, 0);

        if (restore.snapshot) |sn| {
            self.snap_conf = try gpa.dupe(u8, sn.conf);
            self.snap_data = try gpa.dupe(u8, sn.data);
            self.log.restoreSnapshot(sn.index, sn.term);
        } else {
            // The bootstrap membership: voters 0 .. cluster_size - 1.
            const ids = try gpa.alloc(NodeId, cfg.cluster_size);
            defer gpa.free(ids);
            for (ids, 0..) |*id, i| id.* = @intCast(i);
            self.snap_conf = try (Membership{ .voters = ids }).encodeAlloc(gpa);
        }
        self.stable = self.log.snap_index + restore.entries.len;
        self.applied = @max(restore.applied, self.log.snap_index);
        self.commit = self.applied;
        try self.log.entries.ensureTotalCapacity(gpa, restore.entries.len);
        try self.data.ensureTotalCapacity(gpa, restore.entries.len);
        for (restore.entries) |e| {
            const owned = try gpa.dupe(u8, e.data);
            self.log.entries.appendAssumeCapacity(.{ .term = e.term, .kind = e.kind, .command = fingerprint(e) });
            self.data.appendAssumeCapacity(owned);
        }
        self.reloadConf();
        self.resetElectionTimer();
        return self;
    }

    fn idLimit(cfg: Config) u32 {
        return @max(cfg.cluster_size, cfg.max_servers);
    }

    fn validateRestore(self: *Node, r: Restore) InitError!void {
        const hs = r.hard_state;
        const lim = idLimit(self.cfg);
        if (hs.term > types.max_term) return error.InvalidRestore;
        if (hs.voted_for != no_vote and hs.voted_for >= lim) return error.InvalidRestore;
        var first: LogIndex = 1;
        var last_term: Term = 0;
        if (r.snapshot) |sn| {
            if (sn.index == 0 or sn.index > types.max_log_index or sn.term == 0 or sn.term > hs.term) return error.InvalidRestore;
            if (!self.confValid(sn.conf)) return error.InvalidRestore;
            if (sn.data.len > max_snapshot_len) return error.InvalidRestore;
            first = sn.index + 1;
            last_term = sn.term;
        }
        if (r.applied > first - 1 + r.entries.len) return error.InvalidRestore;
        for (r.entries, first..) |e, i| {
            if (e.index != i) return error.InvalidRestore;
            if (e.term < last_term or e.term > hs.term) return error.InvalidRestore;
            if (e.kind == .config and !self.confValid(e.data)) return error.InvalidRestore;
            last_term = e.term;
        }
    }

    /// A membership this node can take: well-formed, every id below
    /// `max_servers`.
    fn confValid(self: *const Node, bytes: []const u8) bool {
        const m = Membership.decode(bytes, self.conf_ids) catch return false;
        const lim = idLimit(self.cfg);
        for ([_][]const NodeId{ m.voters, m.voters_outgoing, m.learners }) |list| {
            for (list) |id| if (id >= lim) return false;
        }
        return true;
    }

    pub fn deinit(self: *Node) void {
        const gpa = self.gpa;
        for (self.data.items) |d| gpa.free(d);
        self.data.deinit(gpa);
        self.log.deinit(gpa);
        self.msgs.deinit(gpa);
        self.out_arena.deinit();
        self.kernel_buf.deinit(gpa);
        gpa.free(self.decode_buf);
        gpa.free(self.votes);
        gpa.free(self.next);
        gpa.free(self.match);
        gpa.free(self.infl_last);
        gpa.free(self.infl_size);
        gpa.free(self.infl_head);
        gpa.free(self.infl_count);
        gpa.free(self.infl_bytes);
        gpa.free(self.recent_active);
        gpa.free(self.read_ack);
        gpa.free(self.voters);
        gpa.free(self.voters_out);
        gpa.free(self.learners);
        gpa.free(self.conf_ids);
        gpa.free(self.scratch);
        gpa.free(self.snap_pending);
        gpa.free(self.snap_age);
        gpa.free(self.snap_conf);
        gpa.free(self.snap_data);
        self.reads.deinit(gpa);
        self.read_out.deinit(gpa);
        self.* = undefined;
    }

    pub fn lastIndex(self: *const Node) LogIndex {
        return self.log.lastIndex();
    }

    /// Index `i`'s entry (borrowing node memory until the next mutation), or
    /// null past the end or at or below the snapshot's last index.
    pub fn entryAt(self: *const Node, i: LogIndex) ?Entry {
        const e = self.log.get(i) orelse return null;
        return .{ .index = i, .term = e.term, .kind = e.kind, .data = self.data.items[@intCast(i - self.log.snap_index - 1)] };
    }

    /// The latest snapshot (borrowing node memory until the next `compact`
    /// or installed snapshot), or null before the first. After `compact`,
    /// persist it, then delete the persisted entries it covers.
    pub fn snapshot(self: *const Node) ?Snapshot {
        if (self.log.snap_index == 0) return null;
        return .{ .index = self.log.snap_index, .term = self.log.snap_term, .conf = self.snap_conf, .data = self.snap_data };
    }

    /// The membership in force (borrowing node memory until the next
    /// mutation).
    pub fn membership(self: *const Node) Membership {
        return Membership.decode(self.confBytes(), self.conf_ids) catch unreachable; // validated before it was taken
    }

    /// `id` votes in the membership in force (C_new or C_old).
    pub fn isVoter(self: *const Node, id: NodeId) bool {
        return id < self.voters.len and (self.voters[id] or self.voters_out[id]);
    }

    /// `id` is a voter or a learner of the membership in force.
    pub fn isMember(self: *const Node, id: NodeId) bool {
        return self.isVoter(id) or (id < self.learners.len and self.learners[id]);
    }

    /// The largest AppendEntries frame this node accepts (`max_append_bytes`
    /// of entries plus the fixed header) — and so the largest frame of any
    /// kind but InstallSnapshot, whose frame is as large as the snapshot
    /// (`message.Message.snapshot_header_len` + membership + image).
    pub fn maxFrameLen(self: *const Node) usize {
        return message.Message.append_header_len + @as(usize, self.cfg.max_append_bytes);
    }

    /// Does `set` (indexed by id) hold a majority of the voters — of both
    /// configurations during joint consensus (§6)?
    fn hasQuorum(self: *const Node, set: []const bool) bool {
        if (!majorityOf(self.voters, set)) return false;
        if (self.joint and self.injected_bug != .joint_incoming_only and !majorityOf(self.voters_out, set)) return false;
        return true;
    }

    fn majorityOf(voters: []const bool, set: []const bool) bool {
        var members: usize = 0;
        var yes: usize = 0;
        for (voters, set) |v, x| {
            members += @intFromBool(v);
            yes += @intFromBool(v and x);
        }
        return members > 0 and yes >= members / 2 + 1;
    }

    fn resetElectionTimer(self: *Node) void {
        self.election_elapsed = 0;
        const j = self.cfg.election_jitter_ticks;
        self.election_timeout = self.cfg.election_ticks + if (j == 0) 0 else self.prng.random().uintLessThan(u32, j);
    }

    // ── inputs ──────────────────────────────────────────────────────────────

    pub fn tick(self: *Node) Allocator.Error!void {
        self.checkNotInReady();
        if (self.role == .leader) {
            // etcd's `tickHeartbeat`: once per (un-jittered) election timeout,
            // the quorum check and the transfer deadline.
            self.election_elapsed += 1;
            if (self.election_elapsed >= self.cfg.election_ticks) {
                self.election_elapsed = 0;
                if (self.cfg.check_quorum) {
                    if (!self.hasQuorum(self.recent_active)) {
                        self.becomeFollower(self.term);
                        self.leader = no_vote;
                        return;
                    }
                    @memset(self.recent_active, false);
                    self.recent_active[self.cfg.id] = true;
                }
                // A transfer not finished within one election timeout is
                // abandoned and this leader takes proposals again (etcd's
                // `abortLeaderTransfer`, hashicorp's ElectionTimeout).
                self.transferee = no_vote;
            }
            for (self.snap_pending, self.snap_age) |p, *age| {
                if (p != 0) age.* +|= 1;
            }
            self.heartbeat_elapsed += 1;
            if (self.heartbeat_elapsed >= self.cfg.heartbeat_ticks) try self.bcastAppend();
            return;
        }
        self.election_elapsed += 1;
        if (self.election_elapsed >= self.election_timeout) {
            if (self.injected_bug == .never_campaign) return;
            // A learner, or a server the membership no longer (or not yet)
            // names as a voter, never campaigns (etcd/raft `promotable`).
            if (!self.isVoter(self.cfg.id)) return self.resetElectionTimer();
            if (self.cfg.pre_vote) try self.preCampaign() else try self.campaign(false);
        }
    }

    /// Append `bytes` as a command entry; returns its index. It is committed
    /// when a `Ready.committed` delivers it — or never, if leadership is lost
    /// first (watch `entryAt(index).term`: a different term means it was
    /// overwritten). The bytes are copied.
    pub fn propose(self: *Node, bytes: []const u8) ProposeError!LogIndex {
        self.checkNotInReady();
        if (self.role != .leader) return error.NotLeader;
        if (self.transferee != no_vote) return error.ProposalDropped;
        // Bounded by the per-message byte cap, not only by the wire's u32
        // length: an entry no AppendEntries can carry would wedge replication.
        if (bytes.len > self.cfg.max_append_bytes - message.Message.entry_header_len) return error.EntryTooLarge;
        const idx = try self.appendLocal(.command, bytes);
        self.bcast_pending = true;
        return idx;
    }

    /// Change the membership (Raft thesis §4; etcd/raft `ProposeConfChange`
    /// with `ConfChangeV2`'s automatic transition): the changes are applied
    /// together to the membership in force and the result is appended as a
    /// `config` entry, which takes effect on every server as soon as it is in
    /// its log (thesis §4.1, hashicorp/raft — not when committed). When at
    /// most one VOTER changes it is a single-server change; when more do, it
    /// is joint consensus (§6): the entry holds C_new as `voters` and C_old as
    /// `voters_outgoing`, every election and commit then needs a majority of
    /// both, and once the entry commits the leader appends C_new alone by
    /// itself (etcd/raft's auto-leave). Returns the entry's index; committed
    /// like any entry (or lost with leadership: propose again on the new
    /// leader). One change at a time: refused (`ConfChangePending`) until the
    /// previous config entry, the joint transition and an entry of this
    /// leader's term have committed. A leader that removes itself keeps
    /// leading until the change commits, without counting itself, then steps
    /// down (thesis §4.2.2).
    pub fn proposeConfChange(self: *Node, changes: []const ConfChange) ConfChangeError!LogIndex {
        self.checkNotInReady();
        if (self.role != .leader) return error.NotLeader;
        if (self.transferee != no_vote) return error.ProposalDropped;
        if (self.joint or self.conf_index > self.commit or !self.committedInTerm()) return error.ConfChangePending;
        if (changes.len == 0) return error.InvalidConfChange;
        const gpa = self.gpa;
        const n = self.voters.len;
        const nv = try gpa.dupe(bool, self.voters);
        defer gpa.free(nv);
        const nl = try gpa.dupe(bool, self.learners);
        defer gpa.free(nl);
        for (changes) |c| switch (c) {
            .add_voter => |id| {
                if (id >= n) return error.InvalidConfChange;
                nv[id] = true;
                nl[id] = false;
            },
            .add_learner => |id| {
                if (id >= n) return error.InvalidConfChange;
                nl[id] = true;
                nv[id] = false;
            },
            .remove => |id| {
                if (id >= n) return error.InvalidConfChange;
                nv[id] = false;
                nl[id] = false;
            },
        };
        var changed: usize = 0;
        var left: usize = 0;
        for (nv, self.voters) |a, b| {
            changed += @intFromBool(a != b);
            left += @intFromBool(a);
        }
        if (left == 0) return error.InvalidConfChange;
        const joint = changed > 1;
        // A voter demoted to learner would sit in C_old and in the learners
        // at once; etcd/raft parks it in `LearnersNext`, this node refuses
        // it inside joint consensus (demote it on its own).
        if (joint) for (nl, self.voters) |l, v| {
            if (l and v) return error.InvalidConfChange;
        };
        const ids = try gpa.alloc(NodeId, 3 * n);
        defer gpa.free(ids);
        const m: Membership = .{
            .voters = listOf(ids[0..n], nv),
            .voters_outgoing = if (joint) listOf(ids[n .. 2 * n], self.voters) else &.{},
            .learners = listOf(ids[2 * n ..], nl),
        };
        const bytes = try m.encodeAlloc(gpa);
        defer gpa.free(bytes);
        if (bytes.len > self.cfg.max_append_bytes - message.Message.entry_header_len) return error.EntryTooLarge;
        const idx = try self.appendLocal(.config, bytes);
        self.bcast_pending = true;
        return idx;
    }

    fn listOf(out: []NodeId, set: []const bool) []const NodeId {
        var k: usize = 0;
        for (set, 0..) |x, id| {
            if (!x) continue;
            out[k] = @intCast(id);
            k += 1;
        }
        return out[0..k];
    }

    /// Compact the log up to `index` (§7; etcd/raft `Storage.CreateSnapshot`
    /// + `Compact`, hashicorp/raft's snapshot + `DeleteRange`): `data` is the
    /// caller's state-machine image after applying every entry up to `index`
    /// (copied); the entries up to it are dropped from memory, and a follower
    /// that needs one of them is sent this snapshot instead. `index` must be
    /// applied (`NotApplied`) and above the current snapshot (`Compacted`).
    /// Afterwards persist `snapshot()` and then delete the persisted entries
    /// up to `index` — a crash in between leaves both, and `Restore` wants
    /// only the entries after the snapshot.
    pub fn compact(self: *Node, index: LogIndex, data: []const u8) CompactError!void {
        self.checkNotInReady();
        if (index <= self.log.snap_index) return error.Compacted;
        if (index > self.applied) return error.NotApplied;
        if (data.len > max_snapshot_len) return error.SnapshotTooLarge;
        const gpa = self.gpa;
        const conf = try gpa.dupe(u8, self.confAt(index));
        errdefer gpa.free(conf);
        const image = try gpa.dupe(u8, data);
        gpa.free(self.snap_conf);
        gpa.free(self.snap_data);
        self.snap_conf = conf;
        self.snap_data = image;
        const drop: usize = @intCast(index - self.log.snap_index);
        for (self.data.items[0..drop]) |d| gpa.free(d);
        const rest = self.data.items.len - drop;
        std.mem.copyForwards([]u8, self.data.items[0..rest], self.data.items[drop..]);
        self.data.shrinkRetainingCapacity(rest);
        self.log.compactTo(index);
    }

    /// The membership in force at `index` (at or above the snapshot): the
    /// newest config entry up to it, else the snapshot's.
    fn confAt(self: *const Node, index: LogIndex) []const u8 {
        var i = index;
        while (i > self.log.snap_index) : (i -= 1) {
            if (self.log.get(i).?.kind == .config) return self.data.items[@intCast(i - self.log.snap_index - 1)];
        }
        return self.snap_conf;
    }

    fn confBytes(self: *const Node) []const u8 {
        return self.confAt(self.lastIndex());
    }

    /// Take the membership in force from the log (its newest config entry)
    /// or the snapshot; called after anything that can change which one that
    /// is. Peers that just joined start with fresh replication state.
    fn reloadConf(self: *Node) void {
        var idx = self.lastIndex();
        while (idx > self.log.snap_index) : (idx -= 1) {
            if (self.log.get(idx).?.kind == .config) break;
        }
        const m = Membership.decode(self.confBytes(), self.conf_ids) catch unreachable; // validated on the way in
        @memcpy(self.scratch, self.voters);
        for (self.scratch, self.learners, self.voters_out) |*was, l, o| was.* = was.* or l or o;
        @memset(self.voters, false);
        @memset(self.voters_out, false);
        @memset(self.learners, false);
        for (m.voters) |id| self.voters[id] = true;
        for (m.voters_outgoing) |id| self.voters_out[id] = true;
        for (m.learners) |id| self.learners[id] = true;
        self.joint = m.isJoint();
        self.conf_index = idx;
        for (self.scratch, 0..) |was, p| {
            if (was or !self.isMember(@intCast(p))) continue;
            // etcd/raft: a new peer's progress starts at the last index,
            // active (so CheckQuorum does not count it against the leader
            // before it could answer).
            self.next[p] = @max(1, self.lastIndex());
            self.match[p] = 0;
            self.infl_count[p] = 0;
            self.infl_bytes[p] = 0;
            self.snap_pending[p] = 0;
            self.recent_active[p] = true;
            self.read_ack[p] = 0;
        }
    }

    /// Hand leadership to `target` (Raft thesis §3.10; etcd/raft
    /// `TransferLeadership`). From now on `propose` refuses
    /// (`error.ProposalDropped`); the target is sent what it is missing and,
    /// once its log matches this leader's, a `timeout_now`, on which it starts
    /// an election at once — no PreVote, and its RequestVote is honoured
    /// inside a CheckQuorum lease. Done when the target wins (this node then
    /// steps down on its RequestVote); abandoned, with proposals accepted
    /// again, if this node is still leader one election timeout later. A
    /// second call for the same target is a no-op; for another target it
    /// restarts the transfer toward that one; for this node itself it cancels
    /// a transfer under way (all as etcd/raft). The target must be a voter
    /// (`InvalidTarget`; etcd/raft ignores a transfer to a learner).
    pub fn transferLeadership(self: *Node, target: NodeId) TransferError!void {
        self.checkNotInReady();
        if (target >= self.voters.len) return error.InvalidTarget;
        if (self.role != .leader) return error.NotLeader;
        if (target != self.cfg.id and !self.isVoter(target)) return error.InvalidTarget;
        if (self.transferee != no_vote) {
            if (self.transferee == target) return;
            self.transferee = no_vote;
        }
        if (target == self.cfg.id) return;
        // The transfer gets one full election timeout from now (etcd).
        self.election_elapsed = 0;
        self.transferee = target;
        if (self.match[target] == self.lastIndex()) try self.sendTimeoutNow(target) else try self.sendAppend(target);
    }

    /// Ask for a linearizable read (Raft thesis §6.4; etcd/raft `ReadIndex`):
    /// when the leader has confirmed it is still the leader, `Ready.read_states`
    /// carries `ctx` with the index to wait for, and a read served after
    /// `applied` reaches it sees every write committed before this call.
    /// Nothing is written to the log. The confirmation is a round of probes
    /// to a quorum (`Config.read_lease`: the lease instead), resent with every
    /// heartbeat until it comes; before this term's first entry has committed
    /// (§8) the read waits for that. A read never confirmed because
    /// leadership was lost (or the probes never got through) simply produces
    /// no `ReadState`: the caller times out and asks again, on the new leader.
    /// Followers do not forward (as `propose`): `error.NotLeader`.
    pub fn readIndex(self: *Node, ctx: u64) ReadError!void {
        self.checkNotInReady();
        if (self.role != .leader) return error.NotLeader;
        try self.reads.append(self.gpa, .{ .ctx = ctx, .index = 0, .seq = 0 });
        try self.startReads();
    }

    /// Decode a frame from peer `from` and step it. A frame that does not
    /// decode is dropped and counted (`malformed_dropped`).
    pub fn stepBytes(self: *Node, from: NodeId, bytes: []const u8) Allocator.Error!void {
        const m = Message.decode(bytes, from, self.cfg.id, self.decode_buf) catch {
            self.malformed_dropped += 1;
            return;
        };
        try self.step(m);
    }

    /// The call order of the module doc is a caller contract: between `ready`
    /// and `advance` the node must not change. Checked in every build mode.
    fn checkNotInReady(self: *const Node) void {
        if (self.in_ready) @panic("raft: the node was used between ready() and advance()");
    }

    pub fn step(self: *Node, m: Message) Allocator.Error!void {
        self.checkNotInReady();
        // Any server id may send (one being added, one just removed); an id
        // outside `max_servers` cannot exist.
        if (m.to != self.cfg.id or m.from >= self.voters.len or m.from == self.cfg.id) {
            self.malformed_dropped += 1;
            return;
        }
        switch (m.body) {
            .append_req => |a| {
                // `Message.decode` refuses these; a message built by another
                // codec reaches here unchecked.
                if (a.prev_log_index > types.max_log_index -| a.entries.len) {
                    self.malformed_dropped += 1;
                    return;
                }
                if (appendBytes(a.entries) > self.cfg.max_append_bytes) {
                    // A hostile or misconfigured leader: refused before anything
                    // is allocated for its entries. No reply (a drop is what
                    // Raft tolerates; see `malformed_dropped`).
                    self.malformed_dropped += 1;
                    return;
                }
                // A membership this node could not take (an id past its
                // `max_servers`, a malformed list) is refused the same way.
                for (a.entries) |e| if (e.kind == .config and !self.confValid(e.data)) {
                    self.malformed_dropped += 1;
                    return;
                };
            },
            .snapshot => |sn| if (sn.index > types.max_log_index or !self.confValid(sn.conf)) {
                self.malformed_dropped += 1;
                return;
            },
            else => {},
        }
        switch (m.body) {
            .vote_req => |v| try self.onVoteReq(m.from, v),
            .vote_resp => |v| try self.onVoteResp(m.from, v),
            .append_req => |a| try self.onAppendReq(m.from, a),
            .append_resp => |a| try self.onAppendResp(m.from, a),
            .pre_vote_req => |v| try self.onPreVoteReq(m.from, v),
            .pre_vote_resp => |v| try self.onPreVoteResp(m.from, v),
            .timeout_now => |t| try self.onTimeoutNow(t),
            .read_req => |r| try self.onReadReq(m.from, r),
            .read_resp => |r| try self.onReadResp(m.from, r),
            .snapshot => |sn| try self.onSnapshot(m.from, sn),
        }
    }

    // ── output ──────────────────────────────────────────────────────────────

    pub fn hasReady(self: *const Node) bool {
        return self.hs_dirty or self.snap_out or self.truncated != null or self.bcast_pending or
            self.read_out.items.len > 0 or self.msgs.items.len > 0 or self.lastIndex() > self.stable or self.commit > self.applied;
    }

    pub fn ready(self: *Node) Allocator.Error!Ready {
        self.checkNotInReady();
        if (self.bcast_pending) {
            // Belt and braces for H1: only a leader broadcasts.
            if (self.role == .leader) try self.bcastAppend() else self.bcast_pending = false;
        }
        const a = self.out_arena.allocator();
        const last = self.lastIndex();

        const first_new: usize = @intCast(self.stable + 1);
        const entries = try a.alloc(Entry, @as(usize, @intCast(last + 1)) - first_new);
        for (entries, first_new..) |*e, i| e.* = self.entryAt(i).?;

        // `commit <= lastIndex()` always holds for the real rules; the
        // `naive_truncation` positive control is what breaks it, and it must
        // be observable rather than crash the run.
        const hi = @max(self.applied, @min(self.commit, last));
        const committed = try a.alloc(Entry, @intCast(hi - self.applied));
        for (committed, @as(usize, @intCast(self.applied + 1))..) |*e, i| e.* = self.entryAt(i).?;

        self.in_ready = true;
        self.ready_last = last;
        self.ready_commit = hi;
        return .{
            .hard_state = if (self.hs_dirty) .{ .term = self.term, .voted_for = self.voted_for } else null,
            .snapshot = if (self.snap_out) self.snapshot() else null,
            .truncate_after = self.truncated,
            .entries = entries,
            .messages = self.msgs.items,
            .committed = committed,
            .read_states = self.read_out.items,
        };
    }

    /// Everything the last `ready` returned is persisted, sent and applied.
    pub fn advance(self: *Node) Allocator.Error!void {
        if (!self.in_ready) @panic("raft: advance() without ready()");
        // Every call that could move the log panics while `in_ready`.
        std.debug.assert(self.ready_last == self.lastIndex());
        self.in_ready = false;
        self.hs_dirty = false;
        self.snap_out = false;
        self.truncated = null;
        self.stable = self.ready_last;
        self.applied = self.ready_commit;
        self.msgs.clearRetainingCapacity();
        self.read_out.clearRetainingCapacity();
        _ = self.out_arena.reset(.retain_capacity);
        if (self.role == .leader) {
            // Only now is the leader's own log durable up to `stable`, so only
            // now may it count toward a majority.
            self.match[self.cfg.id] = self.stable;
            try self.maybeCommit();
            try self.startReads();
        }
    }

    // ── elections ───────────────────────────────────────────────────────────

    /// `transfer`: this election was asked for by the leader
    /// (`timeout_now`); its RequestVotes say so, which lifts the
    /// CheckQuorum lease on the receivers (etcd's `campaignTransfer`).
    fn campaign(self: *Node, transfer: bool) Allocator.Error!void {
        // A term at the ceiling cannot be followed by a new one. Staying a
        // follower here is the whole defence against `term += 1` overflowing
        // (a panic) or wrapping to 0 (a term regression) — see `types.max_term`.
        if (self.term >= types.max_term) {
            self.resetElectionTimer();
            return;
        }
        self.term += 1;
        self.voted_for = self.cfg.id;
        self.hs_dirty = true;
        self.role = .candidate;
        self.leader = no_vote;
        self.resetElectionTimer();
        // A set, not a counter: a duplicated grant must not count twice.
        @memset(self.votes, false);
        self.votes[self.cfg.id] = true;
        if (self.hasQuorum(self.votes)) return self.becomeLeader();
        const li = self.log.info();
        for (0..self.voters.len) |p| {
            if (p == self.cfg.id or !self.isVoter(@intCast(p))) continue;
            try self.send(@intCast(p), .{ .vote_req = .{
                .term = self.term,
                .last_log_index = li.last_index,
                .last_log_term = li.last_term,
                .transfer = transfer,
            } });
        }
    }

    /// PreVote (thesis §9.6): ask for votes in term + 1 without taking it.
    /// Term, vote and hard state stay as they are; a majority of grants
    /// (`onPreVoteResp`) starts the real `campaign`.
    fn preCampaign(self: *Node) Allocator.Error!void {
        // The real election would need term + 1; at the ceiling there is none.
        if (self.term >= types.max_term) {
            self.resetElectionTimer();
            return;
        }
        self.role = .pre_candidate;
        self.leader = no_vote;
        self.resetElectionTimer();
        @memset(self.votes, false);
        self.votes[self.cfg.id] = true;
        if (self.hasQuorum(self.votes)) return self.campaign(false);
        const li = self.log.info();
        for (0..self.voters.len) |p| {
            if (p == self.cfg.id or !self.isVoter(@intCast(p))) continue;
            try self.send(@intCast(p), .{ .pre_vote_req = .{
                .term = self.term + 1,
                .last_log_index = li.last_index,
                .last_log_term = li.last_term,
            } });
        }
    }

    /// Heard from a leader (or is one) within the last `election_ticks`
    /// ticks. etcd/raft's `inLease` without the `checkQuorum` conjunct: a
    /// PreVote is refused on it always (thesis §9.6, hashicorp/raft's "we
    /// have a leader"); a RequestVote only under `check_quorum` (etcd/raft).
    fn leaderLive(self: *const Node) bool {
        return self.leader != no_vote and self.election_elapsed < self.cfg.election_ticks;
    }

    fn onPreVoteReq(self: *Node, from: NodeId, v: message.VoteReq) Allocator.Error!void {
        // Never adopts `v.term` and never records a vote: a pre-vote moves no
        // state on the receiver, only a reply leaves.
        if (v.term > self.term and self.cfg.check_quorum and self.leaderLive()) return; // inside the lease: ignored (etcd)
        // etcd's `canVote` for a pre-vote: a repeat of our vote, or no vote and
        // no leader in this term, or a future term.
        const can_vote = v.term > self.term or
            (v.term == self.term and (self.voted_for == from or (self.voted_for == no_vote and self.leader == no_vote)));
        const up_to_date = safety.logIsAtLeastAsUpToDate(.{ .last_index = v.last_log_index, .last_term = v.last_log_term }, self.log.info());
        const grant = can_vote and up_to_date and !self.leaderLive();
        // A grant carries the request's term (the asker ignores replies older
        // than its own term), a refusal ours (so a stale asker catches up).
        try self.send(from, .{ .pre_vote_resp = .{ .term = if (grant) v.term else self.term, .granted = grant } });
    }

    fn onPreVoteResp(self: *Node, from: NodeId, v: message.VoteResp) Allocator.Error!void {
        // A refusal from a higher term: that term exists, adopt it (etcd).
        // A grant carries OUR prospective term and is not adopted.
        if (!v.granted and v.term > self.term) return self.becomeFollower(v.term);
        if (self.role != .pre_candidate or !v.granted or v.term != self.term + 1) return;
        self.votes[from] = true;
        if (self.hasQuorum(self.votes)) try self.campaign(false);
    }

    /// The leader asks this node to campaign now (leadership transfer). As
    /// etcd/raft's `stepFollower` → `hup(campaignTransfer)`: a higher term is
    /// adopted first; only a follower of the message's term acts (a
    /// candidate or pre-candidate ignores it, etcd's `stepCandidate`), and
    /// never through PreVote, and never a server that is not a voter.
    fn onTimeoutNow(self: *Node, t: message.TimeoutNow) Allocator.Error!void {
        const obs = safety.observeTerm(self.term, t.term);
        if (obs.term_advanced) self.becomeFollower(obs.new_term);
        if (t.term != self.term or self.role != .follower or !self.isVoter(self.cfg.id)) return;
        try self.campaign(true);
    }

    fn sendTimeoutNow(self: *Node, to: NodeId) Allocator.Error!void {
        try self.send(to, .{ .timeout_now = .{ .term = self.term } });
    }

    fn becomeLeader(self: *Node) Allocator.Error!void {
        // §8: a fresh leader commits a no-op of its own term, which is what
        // lets the Figure-8 rule pull earlier-term entries in behind it. It is
        // appended before the role changes: if that fails, a node that already
        // called itself leader would answer reads with a commit index no entry
        // of its term stands behind.
        const noop = try self.appendLocal(.noop, "");
        self.role = .leader;
        self.leader = self.cfg.id;
        // nextIndex starts AT the no-op, so the first AppendEntries carries it
        // instead of failing one consistency check per follower.
        @memset(self.next, noop);
        @memset(self.match, 0);
        self.match[self.cfg.id] = self.stable;
        @memset(self.infl_count, 0);
        @memset(self.infl_bytes, 0);
        @memset(self.snap_pending, 0);
        // CheckQuorum: the leader is always active (etcd); the first check
        // comes one election timeout from now.
        @memset(self.recent_active, false);
        self.recent_active[self.cfg.id] = true;
        self.election_elapsed = 0;
        self.transferee = no_vote;
        self.reads.clearRetainingCapacity();
        @memset(self.read_ack, 0);
        self.read_seq = 0;
        self.term_start = noop;
        try self.bcastAppend();
    }

    /// Adopt a higher term (clearing the vote: one ballot per term, §5.1) or
    /// stay in the current one, and become a follower with a fresh timeout.
    fn becomeFollower(self: *Node, term: Term) void {
        if (term > self.term) {
            self.term = term;
            self.voted_for = no_vote;
            self.hs_dirty = true;
            self.leader = no_vote;
        }
        self.role = .follower;
        // Only a leader transfers (etcd: `reset` aborts it).
        self.transferee = no_vote;
        // A broadcast scheduled while leader must not go out after the step
        // down: `ready` would send the stale tail under the NEW term, as a
        // leader of a term this node never won (review, H1).
        self.bcast_pending = false;
        // Reads asked of a leader that no longer is one are never confirmed.
        self.reads.clearRetainingCapacity();
        self.resetElectionTimer();
    }

    fn onVoteReq(self: *Node, from: NodeId, v: message.VoteReq) Allocator.Error!void {
        // CheckQuorum lease (etcd/raft `Step`, thesis §4.2.3): a node that
        // heard from a leader within an election timeout neither adopts a
        // higher term from a RequestVote nor answers it — unless the
        // election was asked for by the leader (a transfer, etcd's `force`).
        if (v.term > self.term and self.cfg.check_quorum and self.leaderLive() and !v.transfer) return;
        const req: types.RequestVoteReq = .{
            .term = v.term,
            .candidate_id = from,
            .last_log_index = v.last_log_index,
            .last_log_term = v.last_log_term,
        };
        // THE KERNEL: term step-up + one vote per term + §5.4.1.
        var d = safety.handleRequestVote(self.term, self.voted_for, self.log.info(), req);
        if (self.injected_bug == .index_only_up_to_date and !d.grant) {
            const effective: NodeId = if (d.term_advanced) no_vote else self.voted_for;
            const may_vote = effective == no_vote or effective == from;
            if (v.term >= self.term and may_vote and v.last_log_index >= self.lastIndex()) {
                d.grant = true;
                d.voted_for = from;
            }
        }
        // Step down before the grant: a refused vote still adopts the term.
        if (d.term_advanced) self.becomeFollower(d.new_term);
        if (d.grant) {
            if (self.voted_for != d.voted_for) {
                self.voted_for = d.voted_for;
                self.hs_dirty = true;
            }
            // Someone may become leader now; do not campaign against them.
            self.resetElectionTimer();
        }
        try self.send(from, .{ .vote_resp = .{ .term = self.term, .granted = d.grant } });
    }

    fn onVoteResp(self: *Node, from: NodeId, v: message.VoteResp) Allocator.Error!void {
        const obs = safety.observeTerm(self.term, v.term);
        if (obs.term_advanced) return self.becomeFollower(obs.new_term);
        if (self.role != .candidate or v.term != self.term or !v.granted) return;
        self.votes[from] = true;
        if (self.hasQuorum(self.votes)) try self.becomeLeader();
    }

    // ── replication ─────────────────────────────────────────────────────────

    fn appendLocal(self: *Node, kind: EntryKind, bytes: []const u8) Allocator.Error!LogIndex {
        const idx = self.lastIndex() + 1;
        const owned = try self.gpa.dupe(u8, bytes);
        errdefer self.gpa.free(owned);
        try self.data.ensureUnusedCapacity(self.gpa, 1);
        try self.log.append(self.gpa, .{
            .term = self.term,
            .kind = kind,
            .command = fingerprint(.{ .index = idx, .term = self.term, .kind = kind, .data = bytes }),
        });
        self.data.appendAssumeCapacity(owned);
        // Thesis §4.1: a configuration takes effect once it is in the log.
        if (kind == .config) self.reloadConf();
        return idx;
    }

    fn truncateAfter(self: *Node, keep_in: LogIndex) void {
        // A snapshot's entries are committed: never truncated (the kernel
        // never asks; `naive_truncation` might).
        const keep = @max(keep_in, self.log.snap_index);
        if (keep >= self.lastIndex()) return;
        const k: usize = @intCast(keep - self.log.snap_index);
        for (self.data.items[k..]) |d| self.gpa.free(d);
        self.data.shrinkRetainingCapacity(k);
        self.log.truncateAfter(keep);
        if (keep < self.stable) {
            self.stable = keep;
            self.truncated = if (self.truncated) |t| @min(t, keep) else keep;
        }
        // The config entry in force may have gone with the tail: the one
        // before it applies again (thesis §4.1).
        if (self.conf_index > keep) self.reloadConf();
    }

    fn bcastAppend(self: *Node) Allocator.Error!void {
        self.bcast_pending = false;
        self.heartbeat_elapsed = 0;
        for (0..self.voters.len) |p| {
            if (p == self.cfg.id or !self.isMember(@intCast(p))) continue;
            try self.sendAppend(@intCast(p));
        }
        // A read still waiting for its quorum asks again (a lost probe or
        // reply must not strand it until the next election).
        try self.probeReads();
    }

    // ── ReadIndex ───────────────────────────────────────────────────────────

    /// Has an entry of this leader's term committed? Only then is `commit`
    /// known to cover everything every earlier leader committed (§8).
    fn committedInTerm(self: *const Node) bool {
        return self.commit >= self.term_start;
    }

    /// Give the reads that can have one their index, number a probe round for
    /// them and send it; confirm at once what needs no round.
    fn startReads(self: *Node) Allocator.Error!void {
        if (self.role != .leader or !self.committedInTerm()) return;
        var probe = false;
        for (self.reads.items) |*r| {
            if (r.index != 0) continue;
            r.index = self.commit;
            if (!self.leaseReads()) {
                self.read_seq += 1;
                r.seq = self.read_seq;
                probe = true;
            }
        }
        // A broadcast already scheduled (`ready` sends it) carries the probes.
        if (probe and !self.bcast_pending) try self.probeReads();
        try self.settleReads();
    }

    /// Reads answered without a probe round (the lease, or the positive control).
    fn leaseReads(self: *const Node) bool {
        return self.cfg.read_lease or self.injected_bug == .unconfirmed_reads;
    }

    /// Send the newest probe number to every voter, if a read is waiting for one.
    fn probeReads(self: *Node) Allocator.Error!void {
        if (self.read_seq == 0 or self.reads.items.len == 0) return;
        if (self.reads.items[self.reads.items.len - 1].seq == 0) return; // nothing numbered yet
        for (0..self.voters.len) |p| {
            if (p == self.cfg.id or !self.isVoter(@intCast(p))) continue;
            try self.send(@intCast(p), .{ .read_req = .{ .term = self.term, .seq = self.read_seq } });
        }
    }

    /// Move to `read_out` every read, oldest first, whose probe a quorum
    /// (this node included) echoed. A quorum for a later probe covers the
    /// earlier ones: it was sent after them.
    fn settleReads(self: *Node) Allocator.Error!void {
        // All the room first: a failure part way would leave reads in both
        // lists, and they would be reported a second time.
        try self.read_out.ensureUnusedCapacity(self.gpa, self.reads.items.len);
        var done: usize = 0;
        for (self.reads.items) |r| {
            if (r.index == 0) break;
            if (!self.leaseReads()) {
                for (self.scratch, self.read_ack, 0..) |*x, a, p| x.* = p == self.cfg.id or a >= r.seq;
                if (!self.hasQuorum(self.scratch)) break;
            }
            self.read_out.appendAssumeCapacity(.{ .ctx = r.ctx, .index = r.index });
            done += 1;
        }
        if (done > 0) std.mem.copyForwards(PendingRead, self.reads.items, self.reads.items[done..]);
        self.reads.items.len -= done;
    }

    /// A peer's leader asks whether this server still follows it. Answered the
    /// way an AppendEntries heartbeat is: a current-or-newer term makes the
    /// sender this server's leader (election timer reset); an older one is told
    /// the term, so a deposed leader finds out.
    fn onReadReq(self: *Node, from: NodeId, r: message.ReadProbe) Allocator.Error!void {
        if (r.term >= self.term) {
            self.becomeFollower(r.term);
            self.leader = from;
        }
        try self.send(from, .{ .read_resp = .{ .term = self.term, .seq = r.seq } });
    }

    fn onReadResp(self: *Node, from: NodeId, r: message.ReadProbe) Allocator.Error!void {
        const obs = safety.observeTerm(self.term, r.term);
        if (obs.term_advanced) return self.becomeFollower(obs.new_term);
        if (self.role != .leader or r.term != self.term) return;
        // A probe number never handed out: forged or from an earlier leadership.
        if (r.seq > self.read_seq) {
            self.malformed_dropped += 1;
            return;
        }
        self.recent_active[from] = true;
        if (r.seq > self.read_ack[from]) self.read_ack[from] = r.seq;
        try self.settleReads();
    }

    fn sendAppend(self: *Node, to: NodeId) Allocator.Error!void {
        const a = self.out_arena.allocator();
        if (self.snap_pending[to] != 0) {
            // Waiting for the follower to install a snapshot (etcd's
            // `StateSnapshot`): a keep-alive that holds its election timer
            // off — prev 0 matches any log — and, after one election timeout
            // without an answer, the snapshot again (presumed lost).
            if (self.snap_age[to] >= self.cfg.election_ticks) return self.sendSnapshot(to);
            return self.send(to, .{ .append_req = .{ .term = self.term, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = self.commit, .entries = &.{} } });
        }
        const last = self.lastIndex();
        const prev = self.next[to] - 1;
        // The entry before `nextIndex` is compacted away (§7): the follower
        // can only be caught up from the snapshot.
        if (prev < self.log.snap_index) return self.sendSnapshot(to);
        // A full window sends a heartbeat (no entries): it still carries the
        // commit index and holds elections off, and its ack frees a slot.
        const room: u64 = if (self.inflFull(to)) 0 else @min(last - prev, self.cfg.max_append_entries);
        // etcd's `limitSize`: the longest prefix within the byte cap, but
        // never empty — an entry above the cap goes alone (only a restored
        // log can hold one: `propose` refuses it).
        var count: usize = 0;
        var size: u64 = 0;
        const base: usize = @intCast(prev - self.log.snap_index);
        while (count < room) : (count += 1) {
            const es = message.Message.entry_header_len + self.data.items[base + count].len;
            if (count > 0 and size + es > self.cfg.max_append_bytes) break;
            size += es;
        }
        const entries = try a.alloc(Entry, count);
        for (entries, @as(usize, @intCast(prev + 1))..) |*e, i| {
            const src = self.entryAt(i).?;
            // Copies: a later truncation in this same batch frees the
            // originals, and the message must outlive it until `advance`.
            e.* = src;
            e.data = try a.dupe(u8, src.data);
        }
        if (count > 0) self.inflAdd(to, prev + count, @intCast(@min(size, std.math.maxInt(u32))));
        try self.send(to, .{ .append_req = .{
            .term = self.term,
            .prev_log_index = prev,
            .prev_log_term = self.log.termAt(prev).?,
            .leader_commit = self.commit,
            .entries = entries,
        } });
    }

    /// InstallSnapshot (§7): the whole snapshot in one message (etcd/raft's
    /// `MsgSnap`). Copied: `compact` may replace the snapshot before the
    /// message leaves.
    fn sendSnapshot(self: *Node, to: NodeId) Allocator.Error!void {
        const a = self.out_arena.allocator();
        self.snap_pending[to] = self.log.snap_index;
        self.snap_age[to] = 0;
        self.infl_count[to] = 0;
        self.infl_bytes[to] = 0;
        try self.send(to, .{ .snapshot = .{
            .term = self.term,
            .index = self.log.snap_index,
            .snap_term = self.log.snap_term,
            .conf = try a.dupe(u8, self.snap_conf),
            .data = try a.dupe(u8, self.snap_data),
        } });
    }

    /// InstallSnapshot receiver (§7, Figure 13; etcd/raft `handleSnapshot` /
    /// `restore`). Answered with an `append_resp` whose index is a VERIFIED
    /// one, like any success: the snapshot's index, or this node's commit
    /// index when it already holds more (committed entries match the
    /// leader's — Leader Completeness).
    fn onSnapshot(self: *Node, from: NodeId, sn: message.SnapshotMsg) Allocator.Error!void {
        if (sn.term < self.term) {
            // A stale leader: tell it the term, as a refused AppendEntries does.
            return self.send(from, .{ .append_resp = .{ .term = self.term, .success = false, .index = self.lastIndex() } });
        }
        self.becomeFollower(sn.term);
        self.leader = from;
        if (sn.index <= self.commit) {
            // Already have it, committed (etcd: "ignored snapshot").
            return self.send(from, .{ .append_resp = .{ .term = self.term, .success = true, .index = self.commit } });
        }
        if (self.log.termAt(sn.index)) |t| if (t == sn.snap_term) {
            // The log holds the snapshot's last entry: by Log Matching it
            // holds everything before it too, all committed now — keep the
            // log and fast-forward the commit index (etcd/raft; Figure 13
            // step 6, "retain log entries following it").
            self.commit = sn.index;
            return self.send(from, .{ .append_resp = .{ .term = self.term, .success = true, .index = sn.index } });
        };
        // Discard the whole log and take the snapshot (Figure 13 step 7).
        const gpa = self.gpa;
        const conf = try gpa.dupe(u8, sn.conf);
        errdefer gpa.free(conf);
        const image = try gpa.dupe(u8, sn.data);
        gpa.free(self.snap_conf);
        gpa.free(self.snap_data);
        self.snap_conf = conf;
        self.snap_data = image;
        for (self.data.items) |d| gpa.free(d);
        self.data.clearRetainingCapacity();
        self.log.restoreSnapshot(sn.index, sn.snap_term);
        self.commit = sn.index;
        self.applied = sn.index;
        self.stable = sn.index;
        // The snapshot replaces every persisted entry; no truncation is left
        // to report.
        self.truncated = null;
        self.snap_out = true;
        self.reloadConf();
        try self.send(from, .{ .append_resp = .{ .term = self.term, .success = true, .index = sn.index } });
    }

    fn onAppendReq(self: *Node, from: NodeId, a_in: message.AppendReq) Allocator.Error!void {
        var a = a_in;
        if (a.term >= self.term and a.prev_log_index < self.log.snap_index) {
            // The batch starts inside this node's snapshot. Everything up to
            // the snapshot's last index is committed here, so it matches the
            // leader's log (Leader Completeness, Log Matching): skip those
            // entries and check the rest against the snapshot's last entry
            // (etcd/raft answers such a message with its commit index).
            const covered = self.log.snap_index - a.prev_log_index;
            a.entries = a.entries[@intCast(@min(covered, a.entries.len))..];
            a.prev_log_index = self.log.snap_index;
            a.prev_log_term = self.log.snap_term;
        }
        self.kernel_buf.clearRetainingCapacity();
        try self.kernel_buf.ensureTotalCapacity(self.gpa, a.entries.len);
        for (a.entries) |e| self.kernel_buf.appendAssumeCapacity(.{ .term = e.term, .kind = e.kind, .command = fingerprint(e) });
        const req: types.AppendEntriesReq = .{
            .term = a.term,
            .leader_id = from,
            .prev_log_index = a.prev_log_index,
            .prev_log_term = a.prev_log_term,
            .entries = self.kernel_buf.items,
            .leader_commit = a.leader_commit,
        };
        const term_before = self.term;
        // THE KERNEL: consistency check + conflict-only truncation + commit.
        var out = safety.handleAppendEntries(self.term, &self.log, self.commit, req);
        if (self.injected_bug == .naive_truncation and out.success) {
            out.truncate_to = a.prev_log_index;
            out.append_from = 0;
        }
        if (a.term >= self.term) {
            // A current leader exists: stand down (a candidate of this term
            // lost) and let its heartbeat hold elections off.
            self.becomeFollower(a.term);
            self.leader = from;
        }
        if (out.success) {
            self.truncateAfter(out.truncate_to);
            for (a.entries[out.append_from..]) |e| {
                const owned = try self.gpa.dupe(u8, e.data);
                errdefer self.gpa.free(owned);
                try self.data.ensureUnusedCapacity(self.gpa, 1);
                try self.log.append(self.gpa, .{ .term = e.term, .kind = e.kind, .command = fingerprint(e) });
                self.data.appendAssumeCapacity(owned);
                // Thesis §4.1: in force from the moment it is in the log.
                if (e.kind == .config) self.reloadConf();
            }
            if (out.new_commit_index > self.commit) self.commit = out.new_commit_index;
        }
        var resp: message.AppendResp = .{
            .term = self.term,
            .success = out.success,
            .index = if (out.success) out.match_index else self.lastIndex(),
        };
        // §5.3 conflict-term hint on a log mismatch (not on a stale-term refusal).
        if (!out.success and a.term >= term_before) {
            if (self.log.termAt(a.prev_log_index)) |ct| {
                resp.conflict_term = ct;
                resp.conflict_index = self.firstIndexOfTerm(a.prev_log_index, ct);
            } else {
                resp.conflict_index = self.lastIndex() + 1;
            }
        }
        try self.send(from, .{ .append_resp = resp });
    }

    /// The first index of term `t` in this log (not below the snapshot's
    /// last index), given that `hi` holds term `t` (terms never decrease
    /// along the log: binary search, O(log n)).
    fn firstIndexOfTerm(self: *const Node, hi_index: LogIndex, t: Term) LogIndex {
        var lo: LogIndex = @max(1, self.log.snap_index); // answer in [lo, hi]
        var hi: LogIndex = hi_index;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (self.log.termAt(mid).? < t) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    /// The last index holding term `t` (the snapshot's last index counts),
    /// or null if this log has no entry of that term above its compacted
    /// part (same monotonicity; O(log n)).
    fn lastIndexOfTerm(self: *const Node, t: Term) ?LogIndex {
        const base: LogIndex = @max(1, self.log.snap_index);
        const last_i = self.lastIndex();
        if (last_i < base) return null;
        var lo: LogIndex = base; // first index whose term is > t, in [base, last+1]
        var hi: LogIndex = last_i + 1;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (self.log.termAt(mid).? <= t) lo = mid + 1 else hi = mid;
        }
        if (lo == base) return null; // nothing at or below t here
        const last = lo - 1; // last index with term <= t
        if (self.log.termAt(last).? != t) return null;
        return last;
    }

    fn onAppendResp(self: *Node, from: NodeId, a: message.AppendResp) Allocator.Error!void {
        const obs = safety.observeTerm(self.term, a.term);
        if (obs.term_advanced) return self.becomeFollower(obs.new_term);
        if (self.role != .leader or a.term != self.term) return;
        self.recent_active[from] = true;
        if (a.success) {
            // Rejected, not clamped: a clamp would record the follower as
            // holding the WHOLE log, and `leaderCommitIndex` counts exactly
            // that — one forged response could commit what no majority holds.
            if (a.index > self.lastIndex()) {
                self.malformed_dropped += 1;
                return;
            }
            const progressed = a.index > self.match[from];
            if (progressed) self.match[from] = a.index;
            // The snapshot (or more) has arrived: back to replication from
            // the log.
            if (self.snap_pending[from] != 0 and self.match[from] >= self.snap_pending[from]) self.snap_pending[from] = 0;
            // Everything this ack covers has arrived. If it covered nothing
            // and the window is still full, the oldest message is presumed
            // lost (etcd: `FreeFirstOne` on a heartbeat response).
            self.inflFreeLE(from, a.index);
            if (!progressed and self.inflFull(from)) self.inflFreeFirst(from);
            self.next[from] = @max(self.next[from], self.match[from] + 1);
            try self.maybeCommit();
            if (self.role != .leader) return; // the commit removed this leader
            try self.startReads(); // a commit may have made `commit` a valid read index
            // A transfer waits for the target to hold the whole log (etcd:
            // on the ack that brings `Match` to `lastIndex`).
            if (progressed and from == self.transferee and self.match[from] == self.lastIndex()) try self.sendTimeoutNow(from);
            // Keep streaming only on PROGRESS: a duplicated or stale ack must
            // not fork a second stream; the heartbeat covers the rest. A
            // server the membership dropped is not streamed to.
            if (progressed and self.next[from] <= self.lastIndex() and self.isMember(from)) try self.sendAppend(from);
        } else {
            // Walk back — straight past the follower's end if its hint says
            // so — but never below what it has already confirmed (a stale
            // rejection arriving after a success).
            // With a conflict-term hint (§5.3) it skips a whole term at once:
            // past our last entry of the follower's conflicting term if we
            // have that term, else to the first index of it on the follower.
            const resume_at: LogIndex = if (a.conflict_index == 0)
                a.index +| 1
            else if (a.conflict_term != 0)
                (if (self.lastIndexOfTerm(a.conflict_term)) |li| li + 1 else a.conflict_index)
            else
                a.conflict_index;
            const lowered = @min(self.next[from] -| 1, resume_at);
            const next = @max(self.match[from] + 1, lowered);
            // Retry at once only if the rejection moved us: a follower that
            // keeps rejecting at `match + 1` (it cannot, honestly) would
            // otherwise get the same batch back every round trip.
            const moved = next < self.next[from];
            self.next[from] = next;
            // etcd: a rejection sends the follower back to probing and empties
            // its window — the messages after the gap are useless.
            self.infl_count[from] = 0;
            self.infl_bytes[from] = 0;
            if (moved and self.isMember(from)) try self.sendAppend(from);
        }
    }

    // ── the in-flight window (etcd/raft `tracker.Inflights`) ─────────────────

    fn inflFull(self: *const Node, p: NodeId) bool {
        if (self.infl_count[p] >= self.cfg.max_inflight_msgs) return true;
        const cap = self.cfg.max_inflight_bytes;
        return cap != 0 and self.infl_bytes[p] >= cap;
    }

    fn inflSlot(self: *const Node, p: NodeId, k: u32) usize {
        const cap = self.cfg.max_inflight_msgs;
        return @as(usize, p) * cap + (self.infl_head[p] + k) % cap;
    }

    fn inflAdd(self: *Node, p: NodeId, last: LogIndex, size: u32) void {
        std.debug.assert(!self.inflFull(p));
        const slot = self.inflSlot(p, self.infl_count[p]);
        self.infl_last[slot] = last;
        self.infl_size[slot] = size;
        self.infl_count[p] += 1;
        self.infl_bytes[p] += size;
    }

    fn inflFreeFirst(self: *Node, p: NodeId) void {
        const slot = self.inflSlot(p, 0);
        self.infl_bytes[p] -= self.infl_size[slot];
        self.infl_head[p] = (self.infl_head[p] + 1) % self.cfg.max_inflight_msgs;
        self.infl_count[p] -= 1;
    }

    fn inflFreeLE(self: *Node, p: NodeId, index: LogIndex) void {
        while (self.infl_count[p] > 0 and self.infl_last[self.inflSlot(p, 0)] <= index) self.inflFreeFirst(p);
    }

    fn maybeCommit(self: *Node) Allocator.Error!void {
        // THE KERNEL: the Figure-8 rule, over the membership's voters (both
        // configurations during joint consensus).
        const outgoing: ?[]const bool = if (self.joint and self.injected_bug != .joint_incoming_only) self.voters_out else null;
        const nc = safety.leaderCommitIndexJoint(self.term, self.commit, self.match, self.voters, outgoing, &self.log);
        if (nc > self.commit) {
            self.commit = nc;
            // Followers learn it with the next AppendEntries.
            self.bcast_pending = true;
        }
        // The membership entry in force has committed (and so has an entry
        // of this term, so the log is this leader's own).
        if (self.conf_index > self.commit or !self.committedInTerm()) return;
        if (self.joint) {
            // Leave joint consensus by itself (etcd/raft's auto-leave): C_new
            // alone, the learners kept.
            const n = self.voters.len;
            const ids = try self.gpa.alloc(NodeId, 2 * n);
            defer self.gpa.free(ids);
            const m: Membership = .{ .voters = listOf(ids[0..n], self.voters), .learners = listOf(ids[n..], self.learners) };
            const bytes = try m.encodeAlloc(self.gpa);
            defer self.gpa.free(bytes);
            _ = try self.appendLocal(.config, bytes);
            self.bcast_pending = true;
        } else if (!self.isVoter(self.cfg.id)) {
            // Thesis §4.2.2: a leader removed from the membership leads until
            // that change commits, then steps down (in its term, as
            // hashicorp/raft; it will not campaign again).
            self.becomeFollower(self.term);
            self.leader = no_vote;
        }
    }

    /// An AppendEntries' entry bytes as `max_append_bytes` counts them.
    fn appendBytes(entries: []const Entry) u64 {
        var n: u64 = 0;
        for (entries) |e| n += message.Message.entry_header_len + e.data.len;
        return n;
    }

    fn send(self: *Node, to: NodeId, body: message.Body) Allocator.Error!void {
        try self.msgs.append(self.gpa, .{ .from = self.cfg.id, .to = to, .body = body });
    }
};

// ── tests ───────────────────────────────────────────────────────────────────
//
// An in-memory cluster: each node's "disk" is what it persisted out of its
// Readys, the "network" a FIFO of encoded frames. Crashing a node throws away
// everything but its disk. The model-check proper is `server.zig` (netsim,
// fuzzed faults, all five invariants); these pin the API contract and the
// cases a sweep reaches only by luck.

const testing = std.testing;

const Disk = struct {
    hs: HardState = .{},
    /// The persisted snapshot (`conf`/`data` owned), or null.
    snap: ?Snapshot = null,
    /// Persisted entries after the snapshot.
    entries: std.ArrayList(Entry) = .empty,

    fn deinit(d: *Disk, gpa: Allocator) void {
        for (d.entries.items) |e| gpa.free(e.data);
        d.entries.deinit(gpa);
        d.dropSnap(gpa);
    }

    fn dropSnap(d: *Disk, gpa: Allocator) void {
        if (d.snap) |sn| {
            gpa.free(sn.conf);
            gpa.free(sn.data);
        }
        d.snap = null;
    }

    fn snapIndex(d: *const Disk) LogIndex {
        return if (d.snap) |sn| sn.index else 0;
    }

    fn saveSnap(d: *Disk, gpa: Allocator, sn: Snapshot) !void {
        const conf = try gpa.dupe(u8, sn.conf);
        errdefer gpa.free(conf);
        const data = try gpa.dupe(u8, sn.data);
        d.dropSnap(gpa);
        d.snap = .{ .index = sn.index, .term = sn.term, .conf = conf, .data = data };
    }

    /// After `Node.compact`: the snapshot, then the entries it covers go.
    fn compacted(d: *Disk, gpa: Allocator, sn: Snapshot) !void {
        const old = d.snapIndex();
        try d.saveSnap(gpa, sn);
        const drop: usize = @intCast(@min(sn.index - old, d.entries.items.len));
        for (d.entries.items[0..drop]) |e| gpa.free(e.data);
        const rest = d.entries.items.len - drop;
        std.mem.copyForwards(Entry, d.entries.items[0..rest], d.entries.items[drop..]);
        d.entries.shrinkRetainingCapacity(rest);
    }

    fn persist(d: *Disk, gpa: Allocator, rd: Ready) !void {
        if (rd.hard_state) |hs| d.hs = hs;
        if (rd.snapshot) |sn| {
            // Replaces the whole persisted log.
            for (d.entries.items) |e| gpa.free(e.data);
            d.entries.clearRetainingCapacity();
            try d.saveSnap(gpa, sn);
        }
        if (rd.truncate_after) |t| {
            while (d.snapIndex() + d.entries.items.len > t) gpa.free(d.entries.pop().?.data);
        }
        for (rd.entries) |e| {
            try testing.expectEqual(@as(LogIndex, d.snapIndex() + d.entries.items.len + 1), e.index);
            var c = e;
            c.data = try gpa.dupe(u8, e.data);
            try d.entries.append(gpa, c);
        }
    }
};

const Frame = struct { from: NodeId, to: NodeId, bytes: []u8 };

fn Cluster(comptime n: u32) type {
    return ClusterOf(n, n);
}

/// `n` servers of which the first `boot` are the bootstrap voters (the rest
/// can be added by a membership change).
fn ClusterOf(comptime n: u32, comptime boot: u32) type {
    return struct {
        const Self = @This();
        gpa: Allocator,
        nodes: [n]?Node = @splat(null),
        disks: [n]Disk = @splat(.{}),
        net: std.ArrayList(Frame) = .empty,
        /// What each node's state machine applied, in order.
        applied: [n]std.ArrayList([]u8) = @splat(.empty),
        cut: [n]bool = @splat(false),
        /// The `ReadState`s each node handed out.
        reads: [n]std.ArrayList(ReadState) = @splat(.empty),

        fn init(gpa: Allocator) !Self {
            var c: Self = .{ .gpa = gpa };
            for (0..n) |i| try c.start(@intCast(i));
            return c;
        }

        fn cfg(i: NodeId) Config {
            // Deterministic and staggered: node 0 always times out first.
            return .{ .id = i, .cluster_size = boot, .max_servers = n, .election_ticks = 10 + 5 * i, .election_jitter_ticks = 0, .heartbeat_ticks = 2, .max_append_entries = 4, .seed = i };
        }

        fn start(c: *Self, i: NodeId) !void {
            c.nodes[i] = try Node.init(c.gpa, cfg(i), .{ .hard_state = c.disks[i].hs, .snapshot = c.disks[i].snap, .entries = c.disks[i].entries.items });
            for (c.applied[i].items) |b| c.gpa.free(b);
            c.applied[i].clearRetainingCapacity();
            // The state machine comes back from the snapshot, if any.
            if (c.disks[i].snap) |sn| try c.loadImage(i, sn.data);
        }

        /// The test state machine's image: its applied commands, each
        /// followed by a 0 byte.
        fn image(c: *Self, i: NodeId) ![]u8 {
            var out: std.ArrayList(u8) = .empty;
            for (c.applied[i].items) |b| {
                try out.appendSlice(c.gpa, b);
                try out.append(c.gpa, 0);
            }
            return out.toOwnedSlice(c.gpa);
        }

        fn loadImage(c: *Self, i: NodeId, data: []const u8) !void {
            for (c.applied[i].items) |b| c.gpa.free(b);
            c.applied[i].clearRetainingCapacity();
            var it = std.mem.splitScalar(u8, data, 0);
            while (it.next()) |b| {
                if (it.index == null and b.len == 0) break; // after the last 0
                try c.applied[i].append(c.gpa, try c.gpa.dupe(u8, b));
            }
        }

        /// Snapshot node `i` at its applied index and compact both its log
        /// and its disk.
        fn compactAt(c: *Self, i: NodeId) !void {
            const node = &c.nodes[i].?;
            const img = try c.image(i);
            defer c.gpa.free(img);
            try node.compact(node.applied, img);
            try c.disks[i].compacted(c.gpa, node.snapshot().?);
        }

        fn crash(c: *Self, i: NodeId) void {
            c.nodes[i].?.deinit();
            c.nodes[i] = null;
        }

        fn deinit(c: *Self) void {
            for (&c.nodes) |*m| if (m.*) |*x| x.deinit();
            for (&c.disks) |*d| d.deinit(c.gpa);
            for (c.net.items) |f| c.gpa.free(f.bytes);
            c.net.deinit(c.gpa);
            for (&c.applied) |*a| {
                for (a.items) |b| c.gpa.free(b);
                a.deinit(c.gpa);
            }
            for (&c.reads) |*r| r.deinit(c.gpa);
        }

        fn drain(c: *Self, i: NodeId) !void {
            const node = if (c.nodes[i]) |*x| x else return;
            while (node.hasReady()) {
                const rd = try node.ready();
                try c.disks[i].persist(c.gpa, rd);
                if (rd.snapshot) |sn| try c.loadImage(i, sn.data);
                for (rd.messages) |m| {
                    try c.net.append(c.gpa, .{ .from = m.from, .to = m.to, .bytes = try m.encodeAlloc(c.gpa) });
                }
                for (rd.committed) |e| {
                    if (e.kind == .command) try c.applied[i].append(c.gpa, try c.gpa.dupe(u8, e.data));
                }
                try c.reads[i].appendSlice(c.gpa, rd.read_states);
                try node.advance();
            }
        }

        /// Deliver every frame in flight (and what they cause) until quiet.
        fn deliver(c: *Self) !void {
            while (c.net.items.len > 0) {
                const f = c.net.orderedRemove(0);
                defer c.gpa.free(f.bytes);
                if (c.cut[f.from] or c.cut[f.to]) continue;
                const node = if (c.nodes[f.to]) |*x| x else continue;
                try node.stepBytes(f.from, f.bytes);
                try c.drain(f.to);
            }
        }

        fn tickAll(c: *Self, times: usize) !void {
            for (0..times) |_| {
                for (0..n) |i| {
                    const node = if (c.nodes[i]) |*x| x else continue;
                    try node.tick();
                    try c.drain(@intCast(i));
                }
                try c.deliver();
            }
        }

        fn leaderId(c: *const Self) ?NodeId {
            var found: ?NodeId = null;
            for (c.nodes, 0..) |m, i| {
                const x = m orelse continue;
                if (x.role == .leader and !c.cut[i]) found = @intCast(i);
            }
            return found;
        }
    };
}

test "a three-node cluster elects, replicates and applies on every node" {
    var c = try Cluster(3).init(testing.allocator);
    defer c.deinit();
    try c.tickAll(12);
    const l = c.leaderId() orelse return error.NoLeader;
    try testing.expectEqual(@as(NodeId, 0), l);

    _ = try c.nodes[l].?.propose("a=1");
    _ = try c.nodes[l].?.propose("b=2");
    try c.drain(l);
    try c.deliver();
    // No tick: the commit advance is broadcast at once, not left for the
    // next heartbeat.
    for (c.nodes) |m| try testing.expectEqual(c.nodes[l].?.commit, m.?.commit);
    try c.tickAll(3);

    for (c.applied) |a| {
        try testing.expectEqual(@as(usize, 2), a.items.len);
        try testing.expectEqualStrings("a=1", a.items[0]);
        try testing.expectEqualStrings("b=2", a.items[1]);
    }
    // Every node persisted exactly its log.
    for (c.nodes, c.disks) |m, d| try testing.expectEqual(m.?.lastIndex(), d.entries.items.len);
}

test "a single-node cluster elects itself and commits only after advance" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 1, .election_ticks = 3, .election_jitter_ticks = 0, .seed = 1 }, .{});
    defer node.deinit();
    for (0..3) |_| try node.tick();
    try testing.expectEqual(Role.leader, node.role);
    const idx = try node.propose("x");

    // The first Ready asks for the no-op and "x" to be persisted, and commits
    // NOTHING: the leader's own copies are not durable yet.
    var rd = try node.ready();
    try testing.expectEqual(@as(usize, 2), rd.entries.len);
    try testing.expectEqual(@as(usize, 0), rd.committed.len);
    try testing.expectEqual(@as(Term, 1), rd.hard_state.?.term);
    try node.advance();

    // Now they are, and a majority of one holds them.
    rd = try node.ready();
    try testing.expectEqual(@as(usize, 2), rd.committed.len);
    try testing.expectEqual(idx, rd.committed[1].index);
    try testing.expectEqualStrings("x", rd.committed[1].data);
    try node.advance();
    try testing.expect(!node.hasReady());
}

test "the leader counts its own entry toward a majority only once advance confirms it durable" {
    const gpa = testing.allocator;
    var c = try Cluster(3).init(gpa);
    defer c.deinit();
    try c.tickAll(12);
    const l = c.leaderId().?;
    const leader = &c.nodes[l].?;
    const idx = try leader.propose("p");
    // Appended, not persisted: the leader's own slot does not move...
    try testing.expect(leader.match[l] < idx);
    const rd = try leader.ready();
    try testing.expectEqual(idx, rd.entries[rd.entries.len - 1].index);
    // ...nor while the caller is still writing it...
    try testing.expect(leader.match[l] < idx);
    try c.disks[l].persist(gpa, rd);
    try leader.advance();
    // ...only now.
    try testing.expectEqual(idx, leader.match[l]);
}

test "a crashed follower restarts from its disk alone and catches up" {
    var c = try Cluster(3).init(testing.allocator);
    defer c.deinit();
    try c.tickAll(12);
    const l = c.leaderId().?;
    _ = try c.nodes[l].?.propose("one");
    try c.drain(l);
    try c.deliver();
    try c.tickAll(3);

    c.crash(2);
    _ = try c.nodes[l].?.propose("two");
    _ = try c.nodes[l].?.propose("three");
    try c.drain(l);
    try c.deliver();
    try c.tickAll(3);

    try c.start(2);
    try testing.expectEqual(@as(LogIndex, 2), c.nodes[2].?.lastIndex()); // no-op + "one", from disk
    try testing.expectEqual(@as(LogIndex, 0), c.nodes[2].?.commit); // commit is volatile
    try c.tickAll(4);
    // The state machine was rebuilt from the log as the commit index came back.
    try testing.expectEqual(@as(usize, 3), c.applied[2].items.len);
    try testing.expectEqualStrings("three", c.applied[2].items[2]);
}

test "a deposed leader's uncommitted tail is truncated, and the truncation reaches the disk" {
    var c = try Cluster(3).init(testing.allocator);
    defer c.deinit();
    try c.tickAll(12);
    try testing.expectEqual(@as(?NodeId, 0), c.leaderId());

    // Partition the leader away; it keeps accepting proposals nobody gets.
    c.cut[0] = true;
    _ = try c.nodes[0].?.propose("lost-1");
    _ = try c.nodes[0].?.propose("lost-2");
    try c.drain(0);
    try c.deliver();
    try testing.expectEqual(@as(usize, 3), c.disks[0].entries.items.len); // no-op + the two lost ones

    try c.tickAll(30);
    const l = c.leaderId().?;
    try testing.expect(l != 0);
    _ = try c.nodes[l].?.propose("kept");
    try c.drain(l);
    try c.deliver();

    c.cut[0] = false;
    try c.tickAll(10);
    try testing.expectEqual(Role.follower, c.nodes[0].?.role);
    // Node 0's disk lost the stale tail and holds the new leader's log.
    for (c.disks[0].entries.items) |e| {
        try testing.expect(!std.mem.eql(u8, e.data, "lost-1") and !std.mem.eql(u8, e.data, "lost-2"));
    }
    try testing.expectEqual(c.nodes[l].?.lastIndex(), c.disks[0].entries.items.len);
    try testing.expectEqualStrings("kept", c.applied[0].items[c.applied[0].items.len - 1]);
}

/// A node 0 that has won term 1 in a three-node cluster, with `extra`
/// command entries persisted after its no-op.
fn testLeader(gpa: Allocator, extra: usize) !Node {
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .election_ticks = 2, .election_jitter_ticks = 0, .seed = 0 }, .{});
    errdefer node.deinit();
    for (0..2) |_| try node.tick();
    try node.step(.{ .from = 1, .to = 0, .body = .{ .vote_resp = .{ .term = 1, .granted = true } } });
    try testing.expectEqual(Role.leader, node.role);
    // Its own no-op is appended, not yet durable: it must not count yet.
    try testing.expect(node.match[0] < node.lastIndex());
    for (0..extra) |_| _ = try node.propose("x");
    _ = try node.ready();
    try node.advance();
    return node;
}

// ── hostile-peer limits: byte cap and in-flight window (SPEC Backlog 10) ────

/// `testLeader` with a caller's config (id 0 of 3, term 1; `extra` one-byte
/// commands after the no-op, all persisted).
fn testLeaderCfg(gpa: Allocator, cfg: Config, extra: usize) !Node {
    var node = try Node.init(gpa, cfg, .{});
    errdefer node.deinit();
    while (node.role != .candidate) try node.tick();
    try node.step(.{ .from = 1, .to = 0, .body = .{ .vote_resp = .{ .term = node.term, .granted = true } } });
    try testing.expectEqual(Role.leader, node.role);
    for (0..extra) |_| _ = try node.propose("x");
    _ = try node.ready();
    try node.advance();
    return node;
}

fn limitCfg() Config {
    return .{ .id = 0, .cluster_size = 3, .election_ticks = 2, .election_jitter_ticks = 0, .seed = 0 };
}

/// Entry counts of the AppendEntries queued for `to` since `from_msg`.
fn batchesTo(node: *const Node, to: NodeId, from_msg: usize, out: []usize) []usize {
    var n: usize = 0;
    for (node.msgs.items[from_msg..]) |m| {
        if (m.to != to or m.body != .append_req) continue;
        out[n] = m.body.append_req.entries.len;
        n += 1;
    }
    return out[0..n];
}

test "byte cap, follower: an AppendEntries AT the cap is applied, one byte over is dropped before any state moves" {
    const gpa = testing.allocator;
    const H = Message.entry_header_len;
    var cfg: Config = .{ .id = 1, .cluster_size = 3, .seed = 1, .max_append_bytes = 2 * H + 10 };
    var node = try Node.init(gpa, cfg, .{});
    defer node.deinit();
    try testing.expectEqual(Message.append_header_len + 2 * H + 10, node.maxFrameLen());

    const over = [_]Entry{ .{ .index = 1, .term = 1, .data = "abcdef" }, .{ .index = 2, .term = 1, .data = "fghij" } };
    const at = [_]Entry{ .{ .index = 1, .term = 1, .data = "abcde" }, .{ .index = 2, .term = 1, .data = "fghij" } };
    var buf: [128]u8 = undefined;
    // cap + 1, through the wire (the frame is maxFrameLen() + 1 and decodes fine).
    const m_over: Message = .{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &over } } };
    try testing.expectEqual(node.maxFrameLen() + 1, m_over.encodedLen());
    try node.stepBytes(0, buf[0..m_over.encode(&buf)]);
    try testing.expectEqual(@as(u64, 1), node.malformed_dropped);
    try testing.expectEqual(@as(LogIndex, 0), node.lastIndex());
    try testing.expectEqual(@as(Term, 0), node.term); // not even the term moved
    try testing.expect(!node.hasReady()); // and no reply
    // At the cap: accepted and acknowledged.
    const m_at: Message = .{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &at } } };
    try testing.expectEqual(node.maxFrameLen(), m_at.encodedLen());
    try node.stepBytes(0, buf[0..m_at.encode(&buf)]);
    try testing.expectEqual(@as(u64, 1), node.malformed_dropped);
    try testing.expectEqual(@as(LogIndex, 2), node.lastIndex());
    try testing.expect(node.msgs.items[0].body.append_resp.success);

    // The default is etcd's server value.
    cfg = .{ .id = 0, .cluster_size = 1, .seed = 0 };
    try testing.expectEqual(@as(u32, 1 << 20), cfg.max_append_bytes);
    try testing.expectEqual(@as(u32, 512), cfg.max_inflight_msgs);
    try testing.expectEqual(@as(u64, 0), cfg.max_inflight_bytes);
}

test "byte cap, leader: batches stop at the cap, and an entry above it goes alone" {
    const gpa = testing.allocator;
    const H = Message.entry_header_len;
    // Log: no-op (H bytes), then one-byte commands (H + 1 each).
    for ([_]struct { cap: u32, want: usize }{
        .{ .cap = 3 * H + 2, .want = 3 }, // exactly no-op + two commands
        .{ .cap = 3 * H + 1, .want = 2 }, // one byte short of the third
    }) |c| {
        var cfg = limitCfg();
        cfg.max_append_bytes = c.cap;
        var node = try testLeaderCfg(gpa, cfg, 9);
        defer node.deinit();
        node.next[1] = 1;
        node.infl_count[1] = 0;
        node.infl_bytes[1] = 0;
        const from = node.msgs.items.len;
        try node.sendAppend(1);
        var out: [4]usize = undefined;
        try testing.expectEqualSlices(usize, &.{c.want}, batchesTo(&node, 1, from, &out));
    }
    // A restored entry larger than the cap is still sent, alone (etcd's
    // `limitSize`), rather than never.
    const big = "012345678901234567890123456789";
    const ents = [_]Entry{ .{ .index = 1, .term = 1, .data = big }, .{ .index = 2, .term = 1, .data = "y" } };
    var cfg = limitCfg();
    cfg.max_append_bytes = H + 2;
    var node = try Node.init(gpa, cfg, .{ .hard_state = .{ .term = 1 }, .entries = &ents });
    defer node.deinit();
    while (node.role != .candidate) try node.tick();
    try node.step(.{ .from = 1, .to = 0, .body = .{ .vote_resp = .{ .term = node.term, .granted = true } } });
    node.next[1] = 1;
    const from = node.msgs.items.len;
    try node.sendAppend(1);
    var out: [4]usize = undefined;
    try testing.expectEqualSlices(usize, &.{1}, batchesTo(&node, 1, from, &out));
}

test "byte cap, propose: the largest entry one AppendEntries can carry is accepted, one byte more refused" {
    const gpa = testing.allocator;
    var cfg = limitCfg();
    cfg.max_append_bytes = Message.entry_header_len + 8;
    var node = try testLeaderCfg(gpa, cfg, 0);
    defer node.deinit();
    _ = try node.propose("12345678");
    try testing.expectError(error.EntryTooLarge, node.propose("123456789"));
}

test "limits: init refuses a cap no no-op fits in, an empty window, a byte window below one message" {
    const gpa = testing.allocator;
    const H = Message.entry_header_len;
    var cfg = limitCfg();
    cfg.max_append_bytes = H - 1;
    try testing.expectError(error.InvalidConfig, Node.init(gpa, cfg, .{}));
    cfg.max_append_bytes = H;
    var ok = try Node.init(gpa, cfg, .{});
    ok.deinit();
    cfg = limitCfg();
    cfg.max_inflight_msgs = 0;
    try testing.expectError(error.InvalidConfig, Node.init(gpa, cfg, .{}));
    cfg = limitCfg();
    cfg.max_append_bytes = 100;
    cfg.max_inflight_bytes = 99;
    try testing.expectError(error.InvalidConfig, Node.init(gpa, cfg, .{}));
    cfg.max_inflight_bytes = 100;
    ok = try Node.init(gpa, cfg, .{});
    ok.deinit();
}

test "in-flight window: at the cap the leader sends heartbeats only; acks free it, a rejection empties it" {
    const gpa = testing.allocator;
    var cfg = limitCfg();
    cfg.max_inflight_msgs = 2;
    cfg.max_append_entries = 4;
    var node = try testLeaderCfg(gpa, cfg, 19); // log 1..20
    defer node.deinit();
    node.next[1] = 1;
    node.infl_count[1] = 0;
    node.infl_bytes[1] = 0;
    var out: [8]usize = undefined;

    // Two unacknowledged batches fill the window; the third send is a heartbeat.
    var from = node.msgs.items.len;
    for (0..3) |_| try node.sendAppend(1);
    try testing.expectEqualSlices(usize, &.{ 4, 4, 0 }, batchesTo(&node, 1, from, &out));
    // Heartbeats do not count: still exactly two in flight.
    try testing.expectEqual(@as(u32, 2), node.infl_count[1]);

    // An ack covering both (they carried 1..4) frees both, and the stream
    // moves on with a full batch.
    from = node.msgs.items.len;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 4 } } });
    try testing.expectEqualSlices(usize, &.{4}, batchesTo(&node, 1, from, &out));
    try testing.expectEqual(@as(u32, 1), node.infl_count[1]);

    // Fill it again; an ack that covers NOTHING in flight (a heartbeat's)
    // frees the oldest — a lost batch must not wedge the window — and sends
    // nothing by itself.
    try node.sendAppend(1);
    try testing.expectEqual(@as(u32, 2), node.infl_count[1]);
    from = node.msgs.items.len;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 4 } } });
    try testing.expectEqual(@as(u32, 1), node.infl_count[1]);
    try testing.expectEqual(@as(usize, 0), batchesTo(&node, 1, from, &out).len);
    try node.sendAppend(1);
    try testing.expectEqual(@as(u32, 2), node.infl_count[1]);

    // An ack that PROGRESSES but covers none of the in-flight batches (they
    // carry 5..8; it confirms 6) frees nothing: the window stays full and the
    // stream continues with a heartbeat (etcd frees one slot only on a
    // heartbeat response, never on an append progress).
    from = node.msgs.items.len;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 6 } } });
    try testing.expectEqual(@as(LogIndex, 6), node.match[1]);
    try testing.expectEqual(@as(u32, 2), node.infl_count[1]);
    try testing.expectEqualSlices(usize, &.{0}, batchesTo(&node, 1, from, &out));

    // A rejection empties it (the follower goes back to probing).
    node.next[1] = 9;
    from = node.msgs.items.len;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = false, .index = 6 } } });
    try testing.expectEqualSlices(usize, &.{4}, batchesTo(&node, 1, from, &out)); // the retry
    try testing.expectEqual(@as(u32, 1), node.infl_count[1]);
}

test "in-flight window in bytes: acks and a rejection give the bytes back, not only the slots" {
    const gpa = testing.allocator;
    const H = Message.entry_header_len;
    const batch: u64 = 2 * H + 1; // no-op + one command
    var cfg = limitCfg();
    cfg.max_append_bytes = 2 * H + 1;
    cfg.max_inflight_bytes = 2 * batch;
    var node = try testLeaderCfg(gpa, cfg, 9);
    defer node.deinit();
    var out: [4]usize = undefined;
    const reset = struct {
        fn f(nd: *Node) void {
            nd.next[1] = 1;
            nd.match[1] = 0;
            nd.infl_count[1] = 0;
            nd.infl_bytes[1] = 0;
        }
    }.f;

    // Full by bytes; an ack covering both frees their bytes, so the stream
    // goes on with a batch (one command: two would be over the cap), not a
    // heartbeat.
    reset(&node);
    for (0..2) |_| try node.sendAppend(1);
    try testing.expect(node.inflFull(1));
    var from = node.msgs.items.len;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 2 } } });
    try testing.expectEqualSlices(usize, &.{1}, batchesTo(&node, 1, from, &out));
    try testing.expectEqual(@as(u64, H + 1), node.infl_bytes[1]);

    // Full by bytes; a rejection empties the bytes too, so the retry carries entries.
    reset(&node);
    for (0..2) |_| try node.sendAppend(1);
    node.next[1] = 3;
    from = node.msgs.items.len;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = false, .index = 0 } } });
    try testing.expectEqualSlices(usize, &.{2}, batchesTo(&node, 1, from, &out));
}

test "in-flight window in bytes: full at the cap, not one byte below it" {
    const gpa = testing.allocator;
    const H = Message.entry_header_len;
    // Batch from index 1: the no-op and one command, 2H + 1 bytes.
    const batch: u64 = 2 * H + 1;
    for ([_]struct { cap: u64, third: usize }{
        .{ .cap = 2 * batch, .third = 0 }, // two batches reach the cap: heartbeat
        .{ .cap = 2 * batch + 1, .third = 2 }, // one byte of room left: a batch
    }) |c| {
        var cfg = limitCfg();
        cfg.max_append_bytes = 2 * H + 1;
        cfg.max_inflight_bytes = c.cap;
        var node = try testLeaderCfg(gpa, cfg, 9);
        defer node.deinit();
        node.next[1] = 1;
        node.infl_count[1] = 0;
        node.infl_bytes[1] = 0;
        const from = node.msgs.items.len;
        for (0..3) |_| try node.sendAppend(1);
        var out: [4]usize = undefined;
        try testing.expectEqualSlices(usize, &.{ 2, 2, c.third }, batchesTo(&node, 1, from, &out));
    }
}

test "a new leader starts every follower's window empty" {
    const gpa = testing.allocator;
    var cfg = limitCfg();
    cfg.max_inflight_msgs = 1;
    var node = try testLeaderCfg(gpa, cfg, 3);
    defer node.deinit();
    try testing.expectEqual(@as(u32, 1), node.infl_count[1]); // the election's first batch
    // Deposed, then elected again in a later term.
    try node.step(.{ .from = 2, .to = 0, .body = .{ .vote_resp = .{ .term = 5, .granted = false } } });
    while (node.role != .candidate) try node.tick();
    node.infl_count[1] = 1; // a stale count from the earlier term must not survive
    node.infl_bytes[1] = 77;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .vote_resp = .{ .term = node.term, .granted = true } } });
    try testing.expectEqual(Role.leader, node.role);
    // becomeLeader's broadcast found the window empty: it carried entries.
    const last = node.msgs.items[node.msgs.items.len - 2]; // to 1, then to 2
    try testing.expectEqual(@as(NodeId, 1), last.to);
    try testing.expect(last.body.append_req.entries.len > 0);

    // The same for the byte window: stale bytes alone would keep it full.
    cfg = limitCfg();
    cfg.max_append_bytes = 64;
    cfg.max_inflight_bytes = 64;
    var b = try testLeaderCfg(gpa, cfg, 0);
    defer b.deinit();
    try b.step(.{ .from = 2, .to = 0, .body = .{ .vote_resp = .{ .term = 5, .granted = false } } });
    while (b.role != .candidate) try b.tick();
    b.infl_count[1] = 0;
    b.infl_bytes[1] = 64;
    try b.step(.{ .from = 1, .to = 0, .body = .{ .vote_resp = .{ .term = b.term, .granted = true } } });
    const first = b.msgs.items[b.msgs.items.len - 2];
    try testing.expectEqual(@as(NodeId, 1), first.to);
    try testing.expect(first.body.append_req.entries.len > 0);
}

// ── PreVote and CheckQuorum (SPEC Backlog 7) ────────────────────────────────

fn pvCfg(id: NodeId) Config {
    return .{ .id = id, .cluster_size = 3, .election_ticks = 4, .election_jitter_ticks = 0, .seed = id, .pre_vote = true };
}

/// The messages `node` queued since `from` with body tag `tag`.
fn countTag(node: *const Node, from: usize, tag: message.Tag) usize {
    var n: usize = 0;
    for (node.msgs.items[from..]) |m| n += @intFromBool(m.body == tag);
    return n;
}

test "PreVote: a timeout makes a pre-candidate — term, vote and hard state do not move" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, pvCfg(0), .{ .hard_state = .{ .term = 3, .voted_for = 2 } });
    defer node.deinit();
    for (0..3) |_| try node.tick();
    try testing.expectEqual(Role.follower, node.role);
    try node.tick();
    try testing.expectEqual(Role.pre_candidate, node.role);
    try testing.expectEqual(@as(Term, 3), node.term);
    try testing.expectEqual(@as(NodeId, 2), node.voted_for);
    const rd = try node.ready();
    try testing.expect(rd.hard_state == null); // nothing to persist
    try testing.expectEqual(@as(usize, 2), rd.messages.len);
    for (rd.messages) |m| {
        try testing.expectEqual(message.Tag.pre_vote_req, std.meta.activeTag(m.body));
        try testing.expectEqual(@as(Term, 4), m.body.pre_vote_req.term); // the term it WOULD take
    }
    try node.advance();
    // Without a majority it times out again — still a pre-candidate, still term 3.
    for (0..4) |_| try node.tick();
    try testing.expectEqual(Role.pre_candidate, node.role);
    try testing.expectEqual(@as(Term, 3), node.term);

    // Off (the default): the same timeout is a real election.
    var plain = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .election_ticks = 4, .election_jitter_ticks = 0, .seed = 0 }, .{ .hard_state = .{ .term = 3 } });
    defer plain.deinit();
    try testing.expect(!plain.cfg.pre_vote and !plain.cfg.check_quorum);
    for (0..4) |_| try plain.tick();
    try testing.expectEqual(Role.candidate, plain.role);
    try testing.expectEqual(@as(Term, 4), plain.term);
}

test "PreVote: a majority of grants starts the real election; stale grants and same-term refusals do not" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, pvCfg(0), .{ .hard_state = .{ .term = 3 } });
    defer node.deinit();
    for (0..4) |_| try node.tick();
    try testing.expectEqual(Role.pre_candidate, node.role);
    // A grant for another prospective term (an older pre-campaign's) counts nothing.
    try node.step(.{ .from = 1, .to = 0, .body = .{ .pre_vote_resp = .{ .term = 3, .granted = true } } });
    try node.step(.{ .from = 1, .to = 0, .body = .{ .pre_vote_resp = .{ .term = 5, .granted = true } } });
    // A refusal at our own term moves nothing either.
    try node.step(.{ .from = 2, .to = 0, .body = .{ .pre_vote_resp = .{ .term = 3, .granted = false } } });
    try testing.expectEqual(Role.pre_candidate, node.role);
    try testing.expectEqual(@as(Term, 3), node.term);
    // A real grant from node 1: two of three — the election proper starts.
    const from = node.msgs.items.len;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .pre_vote_resp = .{ .term = 4, .granted = true } } });
    try testing.expectEqual(Role.candidate, node.role);
    try testing.expectEqual(@as(Term, 4), node.term);
    try testing.expectEqual(@as(NodeId, 0), node.voted_for);
    try testing.expectEqual(@as(usize, 2), countTag(&node, from, .vote_req));
    // A pre-vote grant reaching a node that is no longer a pre-candidate is ignored.
    try node.step(.{ .from = 2, .to = 0, .body = .{ .pre_vote_resp = .{ .term = 5, .granted = true } } });
    try testing.expectEqual(Role.candidate, node.role);
    try testing.expectEqual(@as(Term, 4), node.term);
}

test "PreVote: a refusal from a higher term is adopted; a single-node cluster elects itself" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, pvCfg(0), .{ .hard_state = .{ .term = 3 } });
    defer node.deinit();
    for (0..4) |_| try node.tick();
    try node.step(.{ .from = 1, .to = 0, .body = .{ .pre_vote_resp = .{ .term = 9, .granted = false } } });
    try testing.expectEqual(Role.follower, node.role);
    try testing.expectEqual(@as(Term, 9), node.term);

    var solo = try Node.init(gpa, .{ .id = 0, .cluster_size = 1, .election_ticks = 2, .election_jitter_ticks = 0, .seed = 0, .pre_vote = true }, .{});
    defer solo.deinit();
    for (0..2) |_| try solo.tick();
    try testing.expectEqual(Role.leader, solo.role);
    try testing.expectEqual(@as(Term, 1), solo.term);

    // At max_term there is no term + 1 to ask for.
    var top = try Node.init(gpa, pvCfg(0), .{ .hard_state = .{ .term = types.max_term } });
    defer top.deinit();
    for (0..8) |_| try top.tick();
    try testing.expectEqual(Role.follower, top.role);
    try testing.expect(!top.hasReady());
}

/// The single `pre_vote_resp` `node` queued since `from`.
fn lastPreVoteResp(node: *const Node, from: usize) !message.VoteResp {
    try testing.expectEqual(from + 1, node.msgs.items.len);
    return node.msgs.items[from].body.pre_vote_resp;
}

test "PreVote receiver: grants only an up-to-date log with no live leader, and never moves its term, vote or timer" {
    const gpa = testing.allocator;
    const ents = [_]Entry{ .{ .index = 1, .term = 1 }, .{ .index = 2, .term = 2 } };
    var f = try Node.init(gpa, pvCfg(1), .{ .hard_state = .{ .term = 2, .voted_for = 2 }, .entries = &ents });
    defer f.deinit();
    try f.tick();
    try testing.expectEqual(@as(u32, 1), f.election_elapsed);

    // Up to date (same last entry), future term: granted, with the request's term.
    var from = f.msgs.items.len;
    try f.step(.{ .from = 0, .to = 1, .body = .{ .pre_vote_req = .{ .term = 3, .last_log_index = 2, .last_log_term = 2 } } });
    var r = try lastPreVoteResp(&f, from);
    try testing.expect(r.granted);
    try testing.expectEqual(@as(Term, 3), r.term);
    try testing.expectEqual(@as(Term, 2), f.term); // not adopted
    try testing.expectEqual(@as(NodeId, 2), f.voted_for); // not recorded
    try testing.expectEqual(@as(u32, 1), f.election_elapsed); // timer not reset
    try testing.expect(!f.hs_dirty);

    // One entry short: refused, with our term.
    from = f.msgs.items.len;
    try f.step(.{ .from = 0, .to = 1, .body = .{ .pre_vote_req = .{ .term = 3, .last_log_index = 1, .last_log_term = 1 } } });
    r = try lastPreVoteResp(&f, from);
    try testing.expect(!r.granted);
    try testing.expectEqual(@as(Term, 2), r.term);
    // Longer but older last term: refused (§5.4.1, term first).
    from = f.msgs.items.len;
    try f.step(.{ .from = 0, .to = 1, .body = .{ .pre_vote_req = .{ .term = 3, .last_log_index = 9, .last_log_term = 1 } } });
    try testing.expect(!(try lastPreVoteResp(&f, from)).granted);
    // Same term as ours, and we already voted for someone else: refused.
    from = f.msgs.items.len;
    try f.step(.{ .from = 0, .to = 1, .body = .{ .pre_vote_req = .{ .term = 2, .last_log_index = 2, .last_log_term = 2 } } });
    try testing.expect(!(try lastPreVoteResp(&f, from)).granted);
    // …but a repeat from the node we voted for is granted (etcd's canVote).
    from = f.msgs.items.len;
    try f.step(.{ .from = 2, .to = 1, .body = .{ .pre_vote_req = .{ .term = 2, .last_log_index = 2, .last_log_term = 2 } } });
    try testing.expect((try lastPreVoteResp(&f, from)).granted);
    // An older term: refused.
    from = f.msgs.items.len;
    try f.step(.{ .from = 0, .to = 1, .body = .{ .pre_vote_req = .{ .term = 1, .last_log_index = 2, .last_log_term = 2 } } });
    try testing.expect(!(try lastPreVoteResp(&f, from)).granted);

    // A leader of term 2 is heard from: it is live, so an up-to-date
    // pre-vote is refused — until a full election_ticks pass without it.
    try f.step(.{ .from = 2, .to = 1, .body = .{ .append_req = .{ .term = 2, .prev_log_index = 2, .prev_log_term = 2, .leader_commit = 0, .entries = &.{} } } });
    try testing.expectEqual(@as(NodeId, 2), f.leader);
    for (0..3) |_| try f.tick(); // 3 < election_ticks (4)
    from = f.msgs.items.len;
    try f.step(.{ .from = 0, .to = 1, .body = .{ .pre_vote_req = .{ .term = 3, .last_log_index = 2, .last_log_term = 2 } } });
    try testing.expect(!(try lastPreVoteResp(&f, from)).granted);
    try testing.expectEqual(@as(Term, 2), f.term);
    var off = f.cfg; // a node of a cluster without pre_vote answers the same way
    off.pre_vote = false;
    f.cfg = off;
    f.election_elapsed = f.cfg.election_ticks; // the leader went quiet for a full timeout
    from = f.msgs.items.len;
    try f.step(.{ .from = 0, .to = 1, .body = .{ .pre_vote_req = .{ .term = 3, .last_log_index = 2, .last_log_term = 2 } } });
    try testing.expect((try lastPreVoteResp(&f, from)).granted);
}

test "PreVote receiver: a live leader refuses a pre-vote" {
    const gpa = testing.allocator;
    // (A pre-vote is answered the same whatever the receiver's own `pre_vote`.)
    var node = try testLeaderCfg(gpa, limitCfg(), 0);
    defer node.deinit();
    for (0..10) |_| try node.tick(); // no CheckQuorum: leadership never lapses
    const from = node.msgs.items.len;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .pre_vote_req = .{ .term = node.term + 1, .last_log_index = 99, .last_log_term = node.term } } });
    const r = node.msgs.items[node.msgs.items.len - 1].body.pre_vote_resp;
    try testing.expect(node.msgs.items.len == from + 1);
    try testing.expect(!r.granted);
    try testing.expectEqual(Role.leader, node.role);
}

fn cqCfg() Config {
    var c = limitCfg();
    c.election_ticks = 4;
    c.check_quorum = true;
    return c;
}

test "CheckQuorum: a leader with no acks steps down at election_ticks, not one tick before" {
    const gpa = testing.allocator;
    var node = try testLeaderCfg(gpa, cqCfg(), 0);
    defer node.deinit();
    const term = node.term;
    for (0..3) |_| try node.tick();
    try testing.expectEqual(Role.leader, node.role);
    try node.tick();
    try testing.expectEqual(Role.follower, node.role);
    try testing.expectEqual(term, node.term); // same term, nothing to persist
    try testing.expectEqual(no_vote, node.leader);

    // Off: the same silence never deposes it.
    var plain = try testLeaderCfg(gpa, limitCfg(), 0);
    defer plain.deinit();
    for (0..40) |_| try plain.tick();
    try testing.expectEqual(Role.leader, plain.role);
}

test "CheckQuorum: one ack per period keeps a 3-node leader; the activity is reset every period" {
    const gpa = testing.allocator;
    var node = try testLeaderCfg(gpa, cqCfg(), 0);
    defer node.deinit();
    const ack: Message = .{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = node.term, .success = true, .index = 1 } } };
    for (0..5) |_| {
        try node.step(ack); // node 1 + the leader = a majority of 3
        for (0..4) |_| try node.tick();
        try testing.expectEqual(Role.leader, node.role);
    }
    // A refusal is activity too (etcd: any MsgAppResp).
    try node.step(.{ .from = 2, .to = 0, .body = .{ .append_resp = .{ .term = node.term, .success = false, .index = 0 } } });
    for (0..4) |_| try node.tick();
    try testing.expectEqual(Role.leader, node.role);
    // An ack from an older term is not.
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = node.term - 1, .success = true, .index = 1 } } });
    // A period with no ack: the previous period's activity does not carry over.
    for (0..3) |_| try node.tick();
    try testing.expectEqual(Role.leader, node.role);
    try node.tick();
    try testing.expectEqual(Role.follower, node.role);
}

test "CheckQuorum lease: inside it a higher-term RequestVote or PreVote is ignored outright; after it, it is answered" {
    const gpa = testing.allocator;
    for ([_]bool{ true, false }) |cq| {
        var cfg = limitCfg();
        cfg.id = 1;
        cfg.election_ticks = 4;
        cfg.check_quorum = cq;
        var f = try Node.init(gpa, cfg, .{ .hard_state = .{ .term = 2 } });
        defer f.deinit();
        try f.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 2, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &.{} } } });
        _ = try f.ready();
        try f.advance();
        for (0..3) |_| try f.tick();
        try f.step(.{ .from = 2, .to = 1, .body = .{ .vote_req = .{ .term = 7, .last_log_index = 5, .last_log_term = 2 } } });
        if (cq) {
            try testing.expectEqual(@as(Term, 2), f.term);
            try testing.expectEqual(no_vote, f.voted_for);
            try testing.expectEqual(@as(usize, 0), f.msgs.items.len); // no reply at all
            try f.step(.{ .from = 2, .to = 1, .body = .{ .pre_vote_req = .{ .term = 7, .last_log_index = 5, .last_log_term = 2 } } });
            try testing.expectEqual(@as(usize, 0), f.msgs.items.len);
            // The lease ends with the election timeout: then the vote is granted.
            f.election_elapsed = f.cfg.election_ticks;
            try f.step(.{ .from = 2, .to = 1, .body = .{ .vote_req = .{ .term = 7, .last_log_index = 5, .last_log_term = 2 } } });
            try testing.expectEqual(@as(Term, 7), f.term);
            try testing.expectEqual(@as(NodeId, 2), f.voted_for);
        } else {
            // Without CheckQuorum (the default) Raft as before: adopted and granted.
            try testing.expectEqual(@as(Term, 7), f.term);
            try testing.expectEqual(@as(NodeId, 2), f.voted_for);
        }
    }
    // A leader with CheckQuorum is inside its own lease.
    var l = try testLeaderCfg(gpa, cqCfg(), 0);
    defer l.deinit();
    const before = l.msgs.items.len;
    try l.step(.{ .from = 1, .to = 0, .body = .{ .vote_req = .{ .term = l.term + 5, .last_log_index = 99, .last_log_term = l.term } } });
    try testing.expectEqual(Role.leader, l.role);
    try testing.expectEqual(before, l.msgs.items.len);
}

test "a rejection's hint skips the follower's gap in one round trip, but never below its match" {
    const gpa = testing.allocator;
    var node = try testLeader(gpa, 19);
    defer node.deinit();
    try testing.expectEqual(@as(LogIndex, 20), node.lastIndex());

    // The leader believes node 1 is caught up; node 1 holds two entries.
    node.next[1] = 21;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = false, .index = 2 } } });
    try testing.expectEqual(@as(LogIndex, 3), node.next[1]); // one round trip, not eighteen
    // The retry went out at once, from the new nextIndex.
    const retry = node.msgs.items[node.msgs.items.len - 1].body.append_req;
    try testing.expectEqual(@as(LogIndex, 2), retry.prev_log_index);

    // A stale rejection arriving after node 1 confirmed index 10 cannot pull
    // nextIndex below 11.
    node.match[1] = 10;
    node.next[1] = 15;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = false, .index = 2 } } });
    try testing.expectEqual(@as(LogIndex, 11), node.next[1]);
    // Without a useful hint it walks back by one.
    node.next[1] = 15;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = false, .index = 20 } } });
    try testing.expectEqual(@as(LogIndex, 14), node.next[1]);
    // A rejection that cannot move it (already at match + 1) sends nothing:
    // the heartbeat retries, not a reply-driven loop.
    node.next[1] = 11;
    const before = node.msgs.items.len;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = false, .index = 2 } } });
    try testing.expectEqual(@as(LogIndex, 11), node.next[1]);
    try testing.expectEqual(before, node.msgs.items.len);
}

/// Drive a leader (term 201, log of 8 terms x 25 entries) against one
/// follower holding a 300-entry divergent tail, delivering frames directly;
/// returns the rejections the follower sent before the logs matched.
/// `strip_hint` removes the conflict-term hint, i.e. a legacy follower.
fn divergentRoundTrips(gpa: Allocator, strip_hint: bool) !usize {
    var lent: [200]Entry = undefined;
    for (&lent, 0..) |*e, i| e.* = .{ .index = i + 1, .term = 1 + i / 25 };
    var fent: [350]Entry = undefined;
    // Shares indices 1..50 (terms 1, 2) with the leader, then 10 own terms.
    for (&fent, 0..) |*e, i| e.* = .{ .index = i + 1, .term = if (i < 50) 1 + i / 25 else 90 + (i - 50) / 30 };
    var leader = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .election_ticks = 2, .election_jitter_ticks = 0, .seed = 0, .max_append_entries = 8 }, .{ .hard_state = .{ .term = 200 }, .entries = &lent });
    defer leader.deinit();
    var follower = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .election_ticks = 1000, .election_jitter_ticks = 0, .seed = 1 }, .{ .hard_state = .{ .term = 99 }, .entries = &fent });
    defer follower.deinit();
    for (0..2) |_| try leader.tick();
    try leader.step(.{ .from = 1, .to = 0, .body = .{ .vote_resp = .{ .term = 201, .granted = true } } });
    try testing.expectEqual(Role.leader, leader.role);

    var rejections: usize = 0;
    var rounds: usize = 0;
    while (leader.match[1] < leader.lastIndex()) : (rounds += 1) {
        try testing.expect(rounds < 1000);
        var frames: std.ArrayList([]u8) = .empty;
        defer {
            for (frames.items) |f| gpa.free(f);
            frames.deinit(gpa);
        }
        const rd = try leader.ready();
        for (rd.messages) |m| if (m.to == 1 and m.body == .append_req) try frames.append(gpa, try m.encodeAlloc(gpa));
        try leader.advance();
        for (frames.items) |f| {
            try follower.stepBytes(0, f);
            const frd = try follower.ready();
            for (frd.messages) |m| {
                if (m.body != .append_resp) continue;
                if (!m.body.append_resp.success) rejections += 1;
                var reply = m;
                if (strip_hint) {
                    reply.body.append_resp.conflict_index = 0;
                    reply.body.append_resp.conflict_term = 0;
                }
                const bytes = try reply.encodeAlloc(gpa);
                defer gpa.free(bytes);
                try leader.stepBytes(1, bytes);
            }
            try follower.advance();
        }
    }
    try testing.expectEqual(leader.lastIndex(), follower.lastIndex());
    for (1..leader.lastIndex() + 1) |i| try testing.expectEqual(leader.log.termAt(i), follower.log.termAt(i));
    return rejections;
}

test "conflict-term hint: a long divergent tail converges in O(terms) round trips, not O(tail)" {
    const with_hint = try divergentRoundTrips(testing.allocator, false);
    const legacy = try divergentRoundTrips(testing.allocator, true);
    // 10 follower terms to skip, plus the probe that finds the shared prefix.
    try testing.expect(with_hint <= 12);
    // A follower without the hint (index-gap hint only) walks back one entry
    // per round trip, past the leader's whole divergent tail.
    try testing.expect(legacy > 100);
}

test "conflict-term hint: leader uses its own last entry of the conflicting term" {
    const gpa = testing.allocator;
    var node = try testLeader(gpa, 19); // 20 entries, all term 1
    defer node.deinit();
    node.next[1] = 21;
    // The follower says its entry at the probe has term 1, first at index 4:
    // the leader has term 1 through index 20, so it resumes at 21... which
    // cannot be higher than next - 1, so it steps back by one.
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = false, .index = 50, .conflict_term = 1, .conflict_index = 4 } } });
    try testing.expectEqual(@as(LogIndex, 20), node.next[1]);
    // A conflict term the leader lacks: resume at the follower's first index of it.
    node.next[1] = 20;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = false, .index = 50, .conflict_term = 7, .conflict_index = 6 } } });
    try testing.expectEqual(@as(LogIndex, 6), node.next[1]);
    // Past the follower's end (term 0): its length + 1.
    node.next[1] = 20;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = false, .index = 3, .conflict_term = 0, .conflict_index = 4 } } });
    try testing.expectEqual(@as(LogIndex, 4), node.next[1]);
}

test "conflict-term hint: the follower reports term and first index, or its end" {
    const gpa = testing.allocator;
    const ents = [_]Entry{
        .{ .index = 1, .term = 1 }, .{ .index = 2, .term = 2 }, .{ .index = 3, .term = 2 }, .{ .index = 4, .term = 2 },
    };
    var f = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .election_ticks = 1000, .election_jitter_ticks = 0, .seed = 1 }, .{ .hard_state = .{ .term = 2 }, .entries = &ents });
    defer f.deinit();
    // prev (4, term 3) mismatches the follower's term 2 at 4: hint = (2, first index of 2 = 2).
    try f.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 3, .prev_log_index = 4, .prev_log_term = 3, .leader_commit = 0, .entries = &.{} } } });
    var rd = try f.ready();
    var r = rd.messages[rd.messages.len - 1].body.append_resp;
    try testing.expect(!r.success);
    try testing.expectEqual(@as(Term, 2), r.conflict_term);
    try testing.expectEqual(@as(LogIndex, 2), r.conflict_index);
    try f.advance();
    // prev past the end: no term, one past the last index.
    try f.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 3, .prev_log_index = 9, .prev_log_term = 3, .leader_commit = 0, .entries = &.{} } } });
    rd = try f.ready();
    r = rd.messages[rd.messages.len - 1].body.append_resp;
    try testing.expectEqual(@as(Term, 0), r.conflict_term);
    try testing.expectEqual(@as(LogIndex, 5), r.conflict_index);
    try f.advance();
    // A stale leader gets no hint.
    try f.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 9, .prev_log_term = 1, .leader_commit = 0, .entries = &.{} } } });
    rd = try f.ready();
    r = rd.messages[rd.messages.len - 1].body.append_resp;
    try testing.expectEqual(@as(LogIndex, 0), r.conflict_index);
}

test "H1: a leader deposed before its next ready sends no AppendEntries under the new term" {
    const gpa = testing.allocator;
    // Three ways to step down between `propose` (which schedules a broadcast)
    // and the `ready` that would send it.
    for (0..3) |way| {
        var node = try testLeader(gpa, 3);
        defer node.deinit();
        _ = try node.propose("y");
        switch (way) {
            0 => try node.step(.{ .from = 1, .to = 0, .body = .{ .vote_req = .{ .term = 2, .last_log_index = 0, .last_log_term = 0 } } }),
            1 => try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 2, .success = false, .index = 0 } } }),
            // A new leader's AppendEntries that TRUNCATES this node's own
            // tail — the stale `next[]` would then point past the log.
            else => try node.step(.{ .from = 1, .to = 0, .body = .{ .append_req = .{
                .term = 2,
                .prev_log_index = 1,
                .prev_log_term = 1,
                .leader_commit = 0,
                .entries = &.{.{ .index = 2, .term = 2, .data = "z" }},
            } } }),
        }
        try testing.expectEqual(Role.follower, node.role);
        const rd = try node.ready();
        for (rd.messages) |m| try testing.expect(m.body != .append_req);
        try node.advance();
    }
}

test "a duplicated success ack does not fork a second replication stream" {
    const gpa = testing.allocator;
    var node = try testLeader(gpa, 20);
    defer node.deinit();
    node.msgs.clearRetainingCapacity();
    const ack: Message = .{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 8 } } };
    try node.step(ack);
    try testing.expectEqual(@as(usize, 1), node.msgs.items.len); // progress: stream on
    try node.step(ack);
    try testing.expectEqual(@as(usize, 1), node.msgs.items.len); // duplicate: nothing
    // A stale, smaller ack (reordered) never lowers what node 1 confirmed.
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 3 } } });
    try testing.expectEqual(@as(LogIndex, 8), node.match[1]);
}

test "a candidate counts only grants for ITS term (a late grant from an older candidacy is ignored)" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .election_ticks = 2, .election_jitter_ticks = 0, .seed = 0 }, .{});
    defer node.deinit();
    for (0..4) |_| try node.tick(); // two elections: now a candidate of term 2
    try testing.expectEqual(@as(Term, 2), node.term);
    try testing.expectEqual(Role.candidate, node.role);
    // Node 1's grant from term 1 arrives late. Counting it would make this a
    // term-2 leader on a ballot nobody cast in term 2.
    try node.step(.{ .from = 1, .to = 0, .body = .{ .vote_resp = .{ .term = 1, .granted = true } } });
    try testing.expectEqual(Role.candidate, node.role);
    try node.step(.{ .from = 1, .to = 0, .body = .{ .vote_resp = .{ .term = 2, .granted = true } } });
    try testing.expectEqual(Role.leader, node.role);
}

test "a success reply advertises the VERIFIED prefix, never an unchecked stale tail" {
    const gpa = testing.allocator;
    const tail = [_]Entry{ .{ .index = 1, .term = 1 }, .{ .index = 2, .term = 1 }, .{ .index = 3, .term = 1 } };
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{ .hard_state = .{ .term = 1 }, .entries = &tail });
    defer node.deinit();
    // A term-2 leader checks only index 1..2; index 3 is neither verified nor
    // in conflict, so it stays — and must not be claimed as replicated.
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_req = .{
        .term = 2,
        .prev_log_index = 1,
        .prev_log_term = 1,
        .leader_commit = 0,
        .entries = &.{.{ .index = 2, .term = 1 }},
    } } });
    try testing.expectEqual(@as(LogIndex, 3), node.lastIndex());
    const r = node.msgs.items[0].body.append_resp;
    try testing.expect(r.success);
    try testing.expectEqual(@as(LogIndex, 2), r.index);
}

test "granting a vote in the CURRENT term resets the election timer" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{ .hard_state = .{ .term = 1 } });
    defer node.deinit();
    for (0..3) |_| try node.tick();
    try testing.expectEqual(@as(u32, 3), node.election_elapsed);
    // Same term: no step-down resets the timer for us; only the grant does.
    try node.step(.{ .from = 1, .to = 0, .body = .{ .vote_req = .{ .term = 1, .last_log_index = 0, .last_log_term = 0 } } });
    try testing.expectEqual(@as(NodeId, 1), node.voted_for);
    try testing.expectEqual(@as(u32, 0), node.election_elapsed);
}

test "only a leader accepts a proposal" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{});
    defer node.deinit();
    try testing.expectError(error.NotLeader, node.propose("x"));
    try testing.expect(!node.hasReady());
}

test "a node at max_term never starts another term (no overflow, no wrap)" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .election_ticks = 2, .election_jitter_ticks = 0, .seed = 0 }, .{
        .hard_state = .{ .term = types.max_term },
    });
    defer node.deinit();
    for (0..10) |_| try node.tick();
    try testing.expectEqual(types.max_term, node.term);
    try testing.expectEqual(Role.follower, node.role);
    try testing.expect(!node.hasReady());
}

test "§5.3: a duplicated AppendEntries never rolls back an applied entry; the naive rule does" {
    const gpa = testing.allocator;
    const es = [_]Entry{
        .{ .index = 1, .term = 1, .data = "1" }, .{ .index = 2, .term = 1, .data = "2" },
        .{ .index = 3, .term = 1, .data = "3" }, .{ .index = 4, .term = 1, .data = "4" },
        .{ .index = 5, .term = 1, .data = "5" },
    };
    const ae1: Message = .{ .from = 1, .to = 0, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = es[0..3] } } };
    const ae2: Message = .{ .from = 1, .to = 0, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 3, .prev_log_term = 1, .leader_commit = 5, .entries = es[3..5] } } };

    for ([_]InjectedBug{ .none, .naive_truncation }) |bug| {
        var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{});
        defer node.deinit();
        node.injected_bug = bug;
        // AE#1, AE#2, then AE#1 again, late — netsim's dup/delay faults.
        for ([_]Message{ ae1, ae2, ae1 }) |m| {
            try node.step(m);
            _ = try node.ready();
            try node.advance();
        }
        switch (bug) {
            .none => {
                try testing.expectEqual(@as(LogIndex, 5), node.lastIndex());
                try testing.expectEqual(@as(LogIndex, 5), node.applied);
            },
            // Index 4 and 5 were applied and are gone from the log.
            else => try testing.expect(node.applied > node.lastIndex()),
        }
    }
}

test "malformed and impossible input is dropped, counted, and moves no state" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{});
    defer node.deinit();
    const garbage = [_][]const u8{ "", &.{0x99}, &.{0x10}, &.{ 0x12, 0, 0 }, &.{0x02} };
    for (garbage) |g| try node.stepBytes(1, g);
    // A sender outside the cluster, and one claiming to be ourselves.
    var buf: [64]u8 = undefined;
    const vr: Message = .{ .from = 7, .to = 0, .body = .{ .vote_req = .{ .term = 9, .last_log_index = 0, .last_log_term = 0 } } };
    const n = vr.encode(&buf);
    try node.stepBytes(7, buf[0..n]);
    try node.stepBytes(0, buf[0..n]);
    try testing.expectEqual(@as(u64, garbage.len + 2), node.malformed_dropped);
    try testing.expectEqual(@as(Term, 0), node.term);
    try testing.expect(!node.hasReady());

    // The guard is not over-tight: the same frame from a real peer is acted on.
    try node.stepBytes(1, buf[0..n]);
    try testing.expectEqual(@as(Term, 9), node.term);
    try testing.expectEqual(@as(NodeId, 1), node.voted_for);
    const rd = try node.ready();
    try testing.expectEqual(@as(NodeId, 1), rd.hard_state.?.voted_for); // persisted before the grant leaves
    try testing.expect(rd.messages[0].body.vote_resp.granted);
    try node.advance();
}

test "a leader drops an AppendEntries response claiming more log than it has" {
    const gpa = testing.allocator;
    var node = try testLeader(gpa, 0);
    defer node.deinit();
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = std.math.maxInt(u64) } } });
    try testing.expectEqual(@as(u64, 1), node.malformed_dropped);
    try testing.expectEqual(@as(LogIndex, 0), node.match[1]);
    try testing.expectEqual(@as(LogIndex, 0), node.commit);
}

test "init refuses an inconsistent config or restore" {
    const gpa = testing.allocator;
    try testing.expectError(error.InvalidConfig, Node.init(gpa, .{ .id = 3, .cluster_size = 3, .seed = 0 }, .{}));
    try testing.expectError(error.InvalidConfig, Node.init(gpa, .{ .id = 0, .cluster_size = 3, .election_ticks = 2, .heartbeat_ticks = 2, .seed = 0 }, .{}));
    try testing.expectError(error.InvalidConfig, Node.init(gpa, .{ .id = 0, .cluster_size = 3, .election_ticks = 10, .election_jitter_ticks = std.math.maxInt(u32), .seed = 0 }, .{}));
    const gap = [_]Entry{ .{ .index = 1, .term = 1 }, .{ .index = 3, .term = 1 } };
    try testing.expectError(error.InvalidRestore, Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{ .hard_state = .{ .term = 1 }, .entries = &gap }));
    const future = [_]Entry{.{ .index = 1, .term = 2 }};
    try testing.expectError(error.InvalidRestore, Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{ .hard_state = .{ .term = 1 }, .entries = &future }));
    try testing.expectError(error.InvalidRestore, Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{ .hard_state = .{ .term = 1, .voted_for = 5 } }));
    // More applied than there are entries to have applied.
    try testing.expectError(error.InvalidRestore, Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{ .hard_state = .{ .term = 1 }, .applied = 1 }));
}

// ── PreVote / CheckQuorum: the bookkeeping the delta mutation run found unpinned ──

test "CheckQuorum: the stepping-down tick sends no AppendEntries" {
    const gpa = testing.allocator;
    var node = try testLeaderCfg(gpa, cqCfg(), 0);
    defer node.deinit();
    for (0..3) |_| try node.tick();
    const from = node.msgs.items.len;
    try node.tick();
    try testing.expectEqual(Role.follower, node.role);
    try testing.expectEqual(@as(usize, 0), countTag(&node, from, .append_req));
}

test "CheckQuorum: a re-elected leader's first check counts only this term's acks, a full election_ticks after winning" {
    const gpa = testing.allocator;
    var node = try testLeaderCfg(gpa, cqCfg(), 0);
    defer node.deinit();
    // Node 1 acked in the first leadership…
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = node.term, .success = true, .index = 1 } } });
    // …which ends; node 0 becomes a candidate and ticks twice more before winning.
    try node.step(.{ .from = 2, .to = 0, .body = .{ .vote_resp = .{ .term = node.term + 1, .granted = false } } });
    while (node.role != .candidate) try node.tick();
    for (0..2) |_| try node.tick();
    try testing.expectEqual(Role.candidate, node.role);
    try node.step(.{ .from = 1, .to = 0, .body = .{ .vote_resp = .{ .term = node.term, .granted = true } } });
    try testing.expectEqual(Role.leader, node.role);
    // The check is election_ticks after the win, not after the candidacy began…
    for (0..3) |_| try node.tick();
    try testing.expectEqual(Role.leader, node.role);
    // …and the old term's ack does not count: no ack this term, so it steps down.
    try node.tick();
    try testing.expectEqual(Role.follower, node.role);
}

test "PreVote: a pre-candidate forgets its leader, so it grants a peer's pre-vote at once" {
    const gpa = testing.allocator;
    var f = try Node.init(gpa, pvCfg(1), .{ .hard_state = .{ .term = 2 } });
    defer f.deinit();
    try f.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 2, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &.{} } } });
    try testing.expectEqual(@as(NodeId, 0), f.leader);
    for (0..4) |_| try f.tick();
    try testing.expectEqual(Role.pre_candidate, f.role);
    try testing.expectEqual(no_vote, f.leader); // etcd: `r.lead = None`
    // Its timer restarted, so the leader would count as live again were it remembered.
    try testing.expectEqual(@as(u32, 0), f.election_elapsed);
    const from = f.msgs.items.len;
    try f.step(.{ .from = 2, .to = 1, .body = .{ .pre_vote_req = .{ .term = 3, .last_log_index = 0, .last_log_term = 0 } } });
    try testing.expect((try lastPreVoteResp(&f, from)).granted);
}

test "PreVote: the next pre-campaign waits a full timeout, and starts from a fresh tally" {
    const gpa = testing.allocator;
    var cfg = pvCfg(0);
    cfg.cluster_size = 5; // a majority is 3
    var node = try Node.init(gpa, cfg, .{ .hard_state = .{ .term = 3 } });
    defer node.deinit();
    for (0..4) |_| try node.tick();
    try testing.expectEqual(Role.pre_candidate, node.role);
    // One grant: 2 of 5.
    try node.step(.{ .from = 1, .to = 0, .body = .{ .pre_vote_resp = .{ .term = 4, .granted = true } } });
    _ = try node.ready();
    try node.advance();
    for (0..3) |_| try node.tick();
    try testing.expect(!node.hasReady()); // no new pre-campaign before the timeout
    try node.tick();
    try testing.expectEqual(@as(usize, 4), countTag(&node, 0, .pre_vote_req));
    // A new round: one grant is 2 of 5 again — node 1's grant from the last
    // round must not be counted.
    try node.step(.{ .from = 2, .to = 0, .body = .{ .pre_vote_resp = .{ .term = 4, .granted = true } } });
    try testing.expectEqual(Role.pre_candidate, node.role);
    try testing.expectEqual(@as(Term, 3), node.term);
}

test "PreVote receiver: same term with a known (lapsed) leader, or an older term from its own candidate, is refused" {
    const gpa = testing.allocator;
    var f = try Node.init(gpa, pvCfg(1), .{ .hard_state = .{ .term = 2 } });
    defer f.deinit();
    try f.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 2, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &.{} } } });
    f.election_elapsed = f.cfg.election_ticks; // not live any more, but still known
    var from = f.msgs.items.len;
    try f.step(.{ .from = 2, .to = 1, .body = .{ .pre_vote_req = .{ .term = 2, .last_log_index = 0, .last_log_term = 0 } } });
    try testing.expect(!(try lastPreVoteResp(&f, from)).granted); // etcd's canVote: r.lead != None

    var g = try Node.init(gpa, pvCfg(1), .{ .hard_state = .{ .term = 2, .voted_for = 2 } });
    defer g.deinit();
    from = g.msgs.items.len;
    try g.step(.{ .from = 2, .to = 1, .body = .{ .pre_vote_req = .{ .term = 1, .last_log_index = 0, .last_log_term = 0 } } });
    try testing.expect(!(try lastPreVoteResp(&g, from)).granted);
}

// ── leadership transfer (SPEC Backlog 7) ────────────────────────────────────

/// `testLeaderCfg` with node `p`'s log acknowledged up to the leader's last index.
fn ackAll(node: *Node, p: NodeId) !void {
    try node.step(.{ .from = p, .to = 0, .body = .{ .append_resp = .{ .term = node.term, .success = true, .index = node.lastIndex() } } });
}

fn trCfg() Config {
    var c = limitCfg();
    c.election_ticks = 4;
    return c;
}

test "transfer: a caught-up target gets timeout_now at once; proposals are dropped while it runs" {
    const gpa = testing.allocator;
    var node = try testLeaderCfg(gpa, trCfg(), 2);
    defer node.deinit();
    try testing.expectError(error.InvalidTarget, node.transferLeadership(3));
    try ackAll(&node, 2);
    try testing.expectEqual(no_vote, node.transferee);
    // No transfer yet: a progressing ack from the would-be target sends nothing of the kind.
    try testing.expectEqual(@as(usize, 0), countTag(&node, 0, .timeout_now));

    var from = node.msgs.items.len;
    try node.transferLeadership(2);
    try testing.expectEqual(@as(NodeId, 2), node.transferee);
    try testing.expectEqual(@as(usize, 1), node.msgs.items.len - from);
    const m = node.msgs.items[from];
    try testing.expectEqual(@as(NodeId, 2), m.to);
    try testing.expectEqual(node.term, m.body.timeout_now.term);
    try testing.expectError(error.ProposalDropped, node.propose("x"));
    try testing.expectEqual(Role.leader, node.role);
    // The same target again: nothing new is sent.
    from = node.msgs.items.len;
    try node.transferLeadership(2);
    try testing.expectEqual(from, node.msgs.items.len);
    // To itself: cancels (etcd), proposals are taken again.
    try node.transferLeadership(0);
    try testing.expectEqual(no_vote, node.transferee);
    _ = try node.propose("y");
    try testing.expectEqual(from, node.msgs.items.len);

    // A follower cannot transfer.
    var f = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .seed = 1 }, .{});
    defer f.deinit();
    try testing.expectError(error.NotLeader, f.transferLeadership(2));
}

test "transfer: a lagging target is caught up first; timeout_now follows the ack that reaches the leader's last index" {
    const gpa = testing.allocator;
    var node = try testLeaderCfg(gpa, trCfg(), 3); // last index 4
    defer node.deinit();
    node.next[2] = 2; // the target holds only the no-op
    node.match[2] = 1;
    var from = node.msgs.items.len;
    try node.transferLeadership(2);
    try testing.expectEqual(@as(usize, 0), countTag(&node, from, .timeout_now));
    try testing.expectEqual(@as(usize, 1), countTag(&node, from, .append_req));
    try testing.expectEqual(@as(usize, 3), node.msgs.items[from].body.append_req.entries.len);
    // A partial ack: not yet.
    from = node.msgs.items.len;
    try node.step(.{ .from = 2, .to = 0, .body = .{ .append_resp = .{ .term = node.term, .success = true, .index = 3 } } });
    try testing.expectEqual(@as(usize, 0), countTag(&node, from, .timeout_now));
    // Another follower reaching the end: not it.
    try ackAll(&node, 1);
    try testing.expectEqual(@as(usize, 0), countTag(&node, from, .timeout_now));
    // The target reaching the end: now, once.
    try ackAll(&node, 2);
    try testing.expectEqual(@as(usize, 1), countTag(&node, from, .timeout_now));
    // A duplicate of that ack (no progress) does not repeat it.
    try ackAll(&node, 2);
    try testing.expectEqual(@as(usize, 1), countTag(&node, from, .timeout_now));
}

test "transfer: abandoned one election timeout after it started, not one tick before" {
    const gpa = testing.allocator;
    var node = try testLeaderCfg(gpa, trCfg(), 0);
    defer node.deinit();
    try node.tick();
    try node.tick(); // mid-period: the transfer still gets a full timeout
    try node.transferLeadership(1);
    for (0..3) |_| try node.tick();
    try testing.expectEqual(@as(NodeId, 1), node.transferee);
    try testing.expectError(error.ProposalDropped, node.propose("x"));
    try node.tick();
    try testing.expectEqual(no_vote, node.transferee);
    try testing.expectEqual(Role.leader, node.role);
    _ = try node.propose("x");
    // Another target restarts it toward that one (etcd).
    try node.transferLeadership(1);
    try node.transferLeadership(2);
    try testing.expectEqual(@as(NodeId, 2), node.transferee);
}

test "transfer: stepping down ends it, and a new term's leader starts with none" {
    const gpa = testing.allocator;
    var node = try testLeaderCfg(gpa, trCfg(), 0);
    defer node.deinit();
    try node.transferLeadership(1);
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = node.term + 1, .success = false, .index = 0 } } });
    try testing.expectEqual(Role.follower, node.role);
    try testing.expectEqual(no_vote, node.transferee);
    // Re-elected leader with a stale transferee forced in: becomeLeader clears it.
    while (node.role != .candidate) try node.tick();
    node.transferee = 1;
    try node.step(.{ .from = 2, .to = 0, .body = .{ .vote_resp = .{ .term = node.term, .granted = true } } });
    try testing.expectEqual(Role.leader, node.role);
    try testing.expectEqual(no_vote, node.transferee);
    _ = try node.propose("x");
}

test "timeout_now: a follower campaigns at once, flagged, without PreVote; stale or non-follower ignores it" {
    const gpa = testing.allocator;
    var cfg = pvCfg(1); // pre_vote on: the transfer must bypass it
    cfg.election_ticks = 50;
    var f = try Node.init(gpa, cfg, .{ .hard_state = .{ .term = 3 } });
    defer f.deinit();
    // An older term: ignored.
    try f.step(.{ .from = 0, .to = 1, .body = .{ .timeout_now = .{ .term = 2 } } });
    try testing.expectEqual(Role.follower, f.role);
    try testing.expectEqual(@as(usize, 0), f.msgs.items.len);
    // Its own term: a real election now, term + 1, RequestVotes carrying the flag.
    try f.step(.{ .from = 0, .to = 1, .body = .{ .timeout_now = .{ .term = 3 } } });
    try testing.expectEqual(Role.candidate, f.role);
    try testing.expectEqual(@as(Term, 4), f.term);
    try testing.expectEqual(@as(usize, 0), countTag(&f, 0, .pre_vote_req));
    try testing.expectEqual(@as(usize, 2), countTag(&f, 0, .vote_req));
    for (f.msgs.items) |m| try testing.expect(m.body.vote_req.transfer);
    // A candidate ignores one (etcd's stepCandidate).
    const n = f.msgs.items.len;
    try f.step(.{ .from = 0, .to = 1, .body = .{ .timeout_now = .{ .term = 4 } } });
    try testing.expectEqual(@as(Term, 4), f.term);
    try testing.expectEqual(n, f.msgs.items.len);
    // A higher term is adopted first, then the follower campaigns.
    try f.step(.{ .from = 0, .to = 1, .body = .{ .timeout_now = .{ .term = 8 } } });
    try testing.expectEqual(Role.candidate, f.role);
    try testing.expectEqual(@as(Term, 9), f.term);

    // A pre-candidate ignores one too, and an ordinary election is unflagged.
    var p = try Node.init(gpa, pvCfg(1), .{ .hard_state = .{ .term = 3 } });
    defer p.deinit();
    for (0..4) |_| try p.tick();
    try testing.expectEqual(Role.pre_candidate, p.role);
    try p.step(.{ .from = 0, .to = 1, .body = .{ .timeout_now = .{ .term = 3 } } });
    try testing.expectEqual(Role.pre_candidate, p.role);
    try testing.expectEqual(@as(Term, 3), p.term);
    var q = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .election_ticks = 2, .election_jitter_ticks = 0, .seed = 1 }, .{});
    defer q.deinit();
    for (0..2) |_| try q.tick();
    try testing.expectEqual(Role.candidate, q.role);
    for (q.msgs.items) |m| try testing.expect(!m.body.vote_req.transfer);
}

test "transfer vote: honoured inside a CheckQuorum lease, by a follower and by the old leader" {
    const gpa = testing.allocator;
    var cfg = cqCfg();
    cfg.id = 1;
    var f = try Node.init(gpa, cfg, .{ .hard_state = .{ .term = 2 } });
    defer f.deinit();
    try f.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 2, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &.{} } } });
    _ = try f.ready();
    try f.advance();
    try testing.expect(f.leaderLive());
    // Unflagged: ignored (the lease). Flagged: adopted and granted.
    try f.step(.{ .from = 2, .to = 1, .body = .{ .vote_req = .{ .term = 3, .last_log_index = 0, .last_log_term = 0 } } });
    try testing.expectEqual(@as(Term, 2), f.term);
    try f.step(.{ .from = 2, .to = 1, .body = .{ .vote_req = .{ .term = 3, .last_log_index = 0, .last_log_term = 0, .transfer = true } } });
    try testing.expectEqual(@as(Term, 3), f.term);
    try testing.expectEqual(@as(NodeId, 2), f.voted_for);
    try testing.expect(f.msgs.items[f.msgs.items.len - 1].body.vote_resp.granted);

    var l = try testLeaderCfg(gpa, cqCfg(), 0);
    defer l.deinit();
    try l.transferLeadership(1);
    try l.step(.{ .from = 1, .to = 0, .body = .{ .vote_req = .{ .term = l.term + 1, .last_log_index = l.lastIndex(), .last_log_term = l.term, .transfer = true } } });
    try testing.expectEqual(Role.follower, l.role);
    try testing.expectEqual(@as(NodeId, 1), l.voted_for);
    try testing.expectEqual(no_vote, l.transferee);
}

test "transfer, end to end: a three-node cluster hands leadership to node 2 in the next term, then commits under it" {
    var c = try Cluster(3).init(testing.allocator);
    defer c.deinit();
    try c.tickAll(12);
    try testing.expectEqual(@as(?NodeId, 0), c.leaderId());
    _ = try c.nodes[0].?.propose("before");
    try c.drain(0);
    try c.deliver();
    try c.nodes[0].?.transferLeadership(2);
    try c.drain(0);
    try c.deliver();
    try testing.expectEqual(@as(?NodeId, 2), c.leaderId());
    try testing.expectEqual(@as(Term, 2), c.nodes[2].?.term);
    for (c.nodes) |m| try testing.expectEqual(@as(Term, 2), m.?.term);
    _ = try c.nodes[2].?.propose("after");
    try c.drain(2);
    try c.deliver();
    try c.tickAll(3);
    for (c.applied) |a| {
        try testing.expectEqual(@as(usize, 2), a.items.len);
        try testing.expectEqualStrings("after", a.items[1]);
    }
}

// ── ReadIndex ───────────────────────────────────────────────────────────────

fn countRead(rd: Ready, tag: message.Tag) usize {
    var n: usize = 0;
    for (rd.messages) |m| n += @intFromBool(std.meta.activeTag(m.body) == tag);
    return n;
}

test "readIndex: a single-node leader answers once its no-op has committed, with the commit index" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 1, .election_ticks = 3, .election_jitter_ticks = 0, .seed = 1 }, .{});
    defer node.deinit();
    try testing.expectError(error.NotLeader, node.readIndex(1));
    for (0..3) |_| try node.tick();
    try node.readIndex(7); // before the no-op is durable: no commit index to promise yet
    var rd = try node.ready();
    try testing.expectEqual(@as(usize, 0), rd.read_states.len);
    try node.advance(); // the no-op commits, the read gets its index
    rd = try node.ready();
    try testing.expectEqual(@as(usize, 1), rd.read_states.len);
    try testing.expectEqual(ReadState{ .ctx = 7, .index = 1 }, rd.read_states[0]);
    try node.advance();
    try testing.expect(!node.hasReady());
    // Later reads are answered at once, at the then current commit index.
    _ = try node.propose("w");
    rd = try node.ready();
    try node.advance();
    rd = try node.ready();
    try node.advance();
    try node.readIndex(8);
    try testing.expect(node.hasReady());
    rd = try node.ready();
    try testing.expectEqual(ReadState{ .ctx = 8, .index = 2 }, rd.read_states[0]);
    try node.advance();
}

test "readIndex: a three-node leader confirms with a quorum round, and sends no log entry" {
    var c = try Cluster(3).init(testing.allocator);
    defer c.deinit();
    try c.tickAll(12);
    const l = c.leaderId().?;
    const leader = &c.nodes[l].?;
    const last = leader.lastIndex();
    try leader.readIndex(41);
    // Asked, not confirmed: the probes are still on the wire.
    try c.drain(l);
    try testing.expectEqual(@as(usize, 0), c.reads[l].items.len);
    try testing.expectEqual(@as(usize, 2), c.net.items.len);
    try c.deliver();
    try testing.expectEqual(@as(usize, 1), c.reads[l].items.len);
    try testing.expectEqual(@as(u64, 41), c.reads[l].items[0].ctx);
    try testing.expectEqual(leader.commit, c.reads[l].items[0].index);
    try testing.expectEqual(last, leader.lastIndex()); // nothing appended
    try testing.expectEqual(@as(usize, 0), c.reads[1].items.len);
}

test "readIndex: a cut-off leader cannot confirm; the probe is resent and the read completes when the link heals" {
    var c = try Cluster(3).init(testing.allocator);
    defer c.deinit();
    try c.tickAll(12);
    const l = c.leaderId().?;
    c.cut[l] = true;
    try c.nodes[l].?.readIndex(5);
    try c.drain(l);
    try c.deliver();
    try c.tickAll(2); // heartbeats go out and are lost; nobody else has timed out yet
    try testing.expectEqual(@as(usize, 0), c.reads[l].items.len);
    c.cut[l] = false;
    try c.tickAll(2);
    try testing.expectEqual(@as(usize, 1), c.reads[l].items.len);
    try testing.expectEqual(@as(u64, 5), c.reads[l].items[0].ctx);
}

test "readIndex: a leader deposed meanwhile never confirms its read (no stale answer)" {
    var c = try Cluster(3).init(testing.allocator);
    defer c.deinit();
    try c.tickAll(12);
    try testing.expectEqual(@as(?NodeId, 0), c.leaderId());
    c.cut[0] = true;
    try c.nodes[0].?.readIndex(9);
    try c.drain(0);
    try c.tickAll(30); // the others elect a new leader
    try testing.expect(c.leaderId().? != 0);
    c.cut[0] = false;
    try c.tickAll(10);
    try testing.expectEqual(Role.follower, c.nodes[0].?.role);
    try testing.expectEqual(@as(usize, 0), c.reads[0].items.len);
    try testing.expectEqual(@as(usize, 0), c.nodes[0].?.reads.items.len);
}

test "readIndex: waits for this term's no-op to commit (section 8), then probes; echoes are matched by probe number" {
    const gpa = testing.allocator;
    var node = try testLeader(gpa, 0);
    defer node.deinit();
    try node.readIndex(1);
    var rd = try node.ready();
    try testing.expectEqual(@as(usize, 0), countRead(rd, .read_req)); // nothing committed yet: no probe
    try node.advance();
    // A follower holds the no-op: it commits, the read is numbered and probed (probe 1).
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 1 } } });
    rd = try node.ready();
    try testing.expectEqual(@as(usize, 2), countRead(rd, .read_req));
    for (rd.messages) |m| if (m.body == .read_req) try testing.expectEqual(message.ReadProbe{ .term = 1, .seq = 1 }, m.body.read_req);
    try node.advance();
    // A second read is probe 2. An echo of probe 1 from peer 2 settles the first only.
    try node.readIndex(2);
    try node.step(.{ .from = 2, .to = 0, .body = .{ .read_resp = .{ .term = 1, .seq = 1 } } });
    rd = try node.ready();
    try testing.expectEqual(@as(usize, 1), rd.read_states.len);
    try testing.expectEqual(ReadState{ .ctx = 1, .index = 1 }, rd.read_states[0]);
    try node.advance();
    try node.step(.{ .from = 2, .to = 0, .body = .{ .read_resp = .{ .term = 1, .seq = 1 } } }); // stale for read 2
    try testing.expect(!node.hasReady() or (try node.ready()).read_states.len == 0);
    if (node.in_ready) try node.advance();
    try node.step(.{ .from = 1, .to = 0, .body = .{ .read_resp = .{ .term = 1, .seq = 2 } } });
    rd = try node.ready();
    try testing.expectEqual(@as(usize, 1), rd.read_states.len);
    try testing.expectEqual(@as(u64, 2), rd.read_states[0].ctx);
    try node.advance();
    // A probe number never handed out is dropped and counted.
    const before = node.malformed_dropped;
    try node.step(.{ .from = 1, .to = 0, .body = .{ .read_resp = .{ .term = 1, .seq = 99 } } });
    try testing.expectEqual(before + 1, node.malformed_dropped);
}

test "readIndex: a follower answers a probe like a heartbeat, and a stale leader is told the newer term" {
    const gpa = testing.allocator;
    var f = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .election_ticks = 5, .election_jitter_ticks = 0, .seed = 1 }, .{ .hard_state = .{ .term = 4 } });
    defer f.deinit();
    for (0..3) |_| try f.tick();
    try f.step(.{ .from = 0, .to = 1, .body = .{ .read_req = .{ .term = 4, .seq = 3 } } });
    try testing.expectEqual(@as(NodeId, 0), f.leader);
    try testing.expectEqual(@as(u32, 0), f.election_elapsed); // the timer was re-armed
    var rd = try f.ready();
    try testing.expectEqual(message.ReadProbe{ .term = 4, .seq = 3 }, rd.messages[0].body.read_resp);
    try f.advance();
    try f.step(.{ .from = 2, .to = 1, .body = .{ .read_req = .{ .term = 2, .seq = 1 } } });
    rd = try f.ready();
    try testing.expectEqual(message.ReadProbe{ .term = 4, .seq = 1 }, rd.messages[0].body.read_resp);
    try testing.expectEqual(@as(NodeId, 0), f.leader); // the stale probe did not change who leads
    try f.advance();
}

test "readIndex: a leader that sees a higher term drops its waiting reads" {
    const gpa = testing.allocator;
    var node = try testLeader(gpa, 0);
    defer node.deinit();
    try node.readIndex(1);
    try testing.expectEqual(@as(usize, 1), node.reads.items.len);
    try node.step(.{ .from = 1, .to = 0, .body = .{ .read_resp = .{ .term = 5, .seq = 1 } } });
    try testing.expectEqual(Role.follower, node.role);
    try testing.expectEqual(@as(usize, 0), node.reads.items.len);
    try testing.expectError(error.NotLeader, node.readIndex(2));
}

test "readIndex: read_lease needs check_quorum, and then answers without a probe round" {
    const gpa = testing.allocator;
    try testing.expectError(error.InvalidConfig, Node.init(gpa, .{ .id = 0, .cluster_size = 3, .read_lease = true, .seed = 0 }, .{}));
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .election_ticks = 2, .election_jitter_ticks = 0, .check_quorum = true, .read_lease = true, .seed = 0 }, .{});
    defer node.deinit();
    for (0..2) |_| try node.tick();
    try node.step(.{ .from = 1, .to = 0, .body = .{ .vote_resp = .{ .term = 1, .granted = true } } });
    _ = try node.ready();
    try node.advance();
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 1 } } });
    var rd = try node.ready();
    try node.advance();
    try node.readIndex(3);
    rd = try node.ready();
    try testing.expectEqual(@as(usize, 0), countRead(rd, .read_req));
    try testing.expectEqual(ReadState{ .ctx = 3, .index = 1 }, rd.read_states[0]);
    try node.advance();
}

// ── membership changes (thesis §4, §6) ──────────────────────────────────────

fn settle(c: anytype, ticks: usize) !void {
    try c.tickAll(ticks);
    try c.deliver();
}

test "membership: a non-member never campaigns; adding it is a single-server change in force once appended" {
    var c = try ClusterOf(4, 3).init(testing.allocator);
    defer c.deinit();
    try settle(&c, 40);
    const l = c.leaderId() orelse return error.NoLeader;
    try testing.expectEqual(@as(NodeId, 0), l);
    // Server 3 is outside the bootstrap membership: never a candidate, and
    // the leader does not replicate to it.
    try testing.expectEqual(Role.follower, c.nodes[3].?.role);
    try testing.expectEqual(@as(Term, 0), c.nodes[3].?.term);
    try testing.expectEqual(@as(LogIndex, 0), c.nodes[3].?.lastIndex());

    const idx = try c.nodes[0].?.proposeConfChange(&.{.{ .add_voter = 3 }});
    // In force on the leader at once, before it commits (thesis §4.1), and
    // a single-server change (no joint consensus).
    try testing.expect(c.nodes[0].?.isVoter(3));
    try testing.expect(!c.nodes[0].?.membership().isJoint());
    try testing.expectError(error.ConfChangePending, c.nodes[0].?.proposeConfChange(&.{.{ .remove = 1 }}));
    try c.drain(0);
    try c.deliver();
    try settle(&c, 6);
    for (c.nodes) |m| {
        try testing.expect(m.?.isVoter(3));
        try testing.expect(m.?.commit >= idx);
    }
    // Four voters: two of them are no longer a majority.
    c.cut[2] = true;
    c.cut[3] = true;
    const before = c.nodes[0].?.commit;
    _ = try c.nodes[0].?.propose("x");
    try settle(&c, 4);
    try testing.expectEqual(before, c.nodes[0].?.commit);
    c.cut[3] = false;
    try settle(&c, 4);
    try testing.expect(c.nodes[0].?.commit > before);
    for (c.applied[3].items, c.applied[0].items[0..c.applied[3].items.len]) |a, b| try testing.expectEqualStrings(b, a);
}

test "membership: refused while the no-op or an earlier change is uncommitted, and for impossible changes" {
    const gpa = testing.allocator;
    var c = try ClusterOf(4, 3).init(gpa);
    defer c.deinit();
    try testing.expectError(error.NotLeader, c.nodes[0].?.proposeConfChange(&.{.{ .add_voter = 3 }}));
    // Elected, but its no-op has not committed yet (nothing delivered).
    for (0..10) |_| try c.nodes[0].?.tick();
    try c.drain(0);
    for (c.net.items) |f| c.gpa.free(f.bytes);
    c.net.clearRetainingCapacity();
    try testing.expectEqual(Role.candidate, c.nodes[0].?.role);
    try settle(&c, 30);
    const l = &c.nodes[c.leaderId().?].?;
    try testing.expectError(error.InvalidConfChange, l.proposeConfChange(&.{}));
    try testing.expectError(error.InvalidConfChange, l.proposeConfChange(&.{.{ .add_voter = 4 }})); // past max_servers
    try testing.expectError(error.InvalidConfChange, l.proposeConfChange(&.{ .{ .remove = 0 }, .{ .remove = 1 }, .{ .remove = 2 } }));
    try testing.expectError(error.InvalidTarget, l.transferLeadership(3)); // not a voter
    // Removing a non-member is a no-op change (etcd/raft) — still an entry.
    _ = try l.proposeConfChange(&.{.{ .remove = 3 }});
}

test "membership: a fresh leader may not change the membership until its no-op commits" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .election_ticks = 3, .election_jitter_ticks = 0, .seed = 1 }, .{});
    defer node.deinit();
    for (0..3) |_| try node.tick();
    try node.step(.{ .from = 1, .to = 0, .body = .{ .vote_resp = .{ .term = 1, .granted = true } } });
    try testing.expectEqual(Role.leader, node.role);
    try testing.expectError(error.ConfChangePending, node.proposeConfChange(&.{.{ .remove = 2 }}));
    var rd = try node.ready();
    _ = &rd;
    try node.advance();
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 1 } } });
    _ = try node.proposeConfChange(&.{.{ .remove = 2 }});
}

test "membership: a leader that removes itself leads without counting itself, then steps down for good" {
    var c = try Cluster(3).init(testing.allocator);
    defer c.deinit();
    try settle(&c, 20);
    try testing.expectEqual(@as(?NodeId, 0), c.leaderId());
    _ = try c.nodes[0].?.proposeConfChange(&.{.{ .remove = 0 }});
    try testing.expect(!c.nodes[0].?.isVoter(0));
    try testing.expectEqual(Role.leader, c.nodes[0].?.role); // until it commits
    try c.drain(0);
    try c.deliver();
    try settle(&c, 2);
    try testing.expect(c.nodes[0].?.role != .leader);
    try settle(&c, 60);
    const l = c.leaderId() orelse return error.NoLeader;
    try testing.expect(l != 0);
    // The removed server stays a follower however long it waits.
    try testing.expectEqual(Role.follower, c.nodes[0].?.role);
    _ = try c.nodes[l].?.propose("after");
    try settle(&c, 4);
    try testing.expectEqualStrings("after", c.applied[l].items[c.applied[l].items.len - 1]);
}

test "membership: the ack that commits a leader's own removal ends its work: no append is sent after the step-down" {
    var c = try Cluster(3).init(testing.allocator);
    defer c.deinit();
    try settle(&c, 20);
    try testing.expectEqual(@as(?NodeId, 0), c.leaderId());
    const idx = try c.nodes[0].?.proposeConfChange(&.{.{ .remove = 0 }});
    try c.drain(0); // the removal entry goes out alone
    // A later entry the removed leader still holds: the acks of `idx` leave it
    // unreplicated, so a leader would stream it on.
    _ = try c.nodes[0].?.propose("later");
    try testing.expect(c.nodes[0].?.lastIndex() > idx);
    var acked = false;
    while (c.net.items.len > 0) {
        const f = c.net.orderedRemove(0);
        defer c.gpa.free(f.bytes);
        if (c.cut[f.from] or c.cut[f.to]) continue;
        const node = &c.nodes[f.to].?;
        try node.stepBytes(f.from, f.bytes);
        if (f.to == 0 and !acked and node.commit >= idx) {
            acked = true;
            try testing.expect(node.role != .leader); // the commit removed it
            for (node.msgs.items) |m| try testing.expect(m.body != .append_req);
        }
        try c.drain(f.to);
    }
    try testing.expect(acked);
}

test "membership: several voters at once go through joint consensus, which needs BOTH majorities and is left by itself" {
    inline for (.{ false, true }) |bug| {
        var c = try ClusterOf(5, 3).init(testing.allocator);
        defer c.deinit();
        try settle(&c, 20);
        try testing.expectEqual(@as(?NodeId, 0), c.leaderId());
        // Let 3 and 4 hold the log first (as learners), so the joint entry
        // is all that is left to replicate.
        _ = try c.nodes[0].?.proposeConfChange(&.{ .{ .add_learner = 3 }, .{ .add_learner = 4 } });
        try settle(&c, 6);
        try testing.expect(c.nodes[3].?.membership().learners.len == 2);
        // C_old {0,1,2} → C_new {0,3,4}: four voters change → joint.
        if (bug) for (&c.nodes) |*m| {
            m.*.?.injected_bug = .joint_incoming_only;
        };
        c.cut[1] = true;
        c.cut[2] = true;
        const before = c.nodes[0].?.commit;
        const idx = try c.nodes[0].?.proposeConfChange(&.{ .{ .remove = 1 }, .{ .remove = 2 }, .{ .add_voter = 3 }, .{ .add_voter = 4 } });
        const m = c.nodes[0].?.membership();
        try testing.expect(m.isJoint());
        try testing.expectEqualSlices(NodeId, &.{ 0, 3, 4 }, m.voters);
        try testing.expectEqualSlices(NodeId, &.{ 0, 1, 2 }, m.voters_outgoing);
        try settle(&c, 6);
        if (bug) {
            // POSITIVE CONTROL: counting C_new alone commits with no majority of C_old.
            try testing.expect(c.nodes[0].?.commit >= idx);
            continue;
        }
        // C_new's majority {0,3,4} holds the entry; C_old's does not.
        try testing.expectEqual(before, c.nodes[0].?.commit);
        c.cut[1] = false;
        try settle(&c, 6);
        // Committed, and the leader appended C_new alone after it (the
        // removed servers are no longer replicated to, so only C_new is
        // sure to have it).
        try testing.expect(c.nodes[0].?.commit > idx);
        for ([_]NodeId{ 0, 3, 4 }) |i| {
            const mm = c.nodes[i].?.membership();
            try testing.expect(!mm.isJoint());
            try testing.expectEqualSlices(NodeId, &.{ 0, 3, 4 }, mm.voters);
        }
        try testing.expect(!c.nodes[0].?.isMember(1));
    }
}

test "membership: a learner replicates but never votes, campaigns or counts; add_voter promotes it" {
    var c = try ClusterOf(4, 3).init(testing.allocator);
    defer c.deinit();
    try settle(&c, 20);
    _ = try c.nodes[0].?.proposeConfChange(&.{.{ .add_learner = 3 }});
    try settle(&c, 6);
    try testing.expect(c.nodes[0].?.isMember(3) and !c.nodes[0].?.isVoter(3));
    _ = try c.nodes[0].?.propose("l");
    try settle(&c, 4);
    try testing.expectEqualStrings("l", c.applied[3].items[c.applied[3].items.len - 1]);
    // With 1 and 2 cut away the learner does not make a majority.
    c.cut[1] = true;
    c.cut[2] = true;
    const before = c.nodes[0].?.commit;
    _ = try c.nodes[0].?.propose("m");
    try settle(&c, 4);
    try testing.expectEqual(before, c.nodes[0].?.commit);
    // Cut the leader off instead: the learner never campaigns.
    c.cut[1] = false;
    c.cut[2] = false;
    try settle(&c, 4);
    c.cut[0] = true;
    try settle(&c, 80);
    try testing.expectEqual(Role.follower, c.nodes[3].?.role);
    const l = c.leaderId() orelse return error.NoLeader;
    try testing.expect(l == 1 or l == 2);
    _ = try c.nodes[l].?.proposeConfChange(&.{.{ .add_voter = 3 }});
    try settle(&c, 6);
    try testing.expect(c.nodes[3].?.isVoter(3));
}

test "membership: truncating an uncommitted config entry brings the previous membership back" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .max_servers = 4, .election_ticks = 10, .election_jitter_ticks = 0, .seed = 1 }, .{});
    defer node.deinit();
    var conf: [64]u8 = undefined;
    const cl = (Membership{ .voters = &.{ 0, 1, 2, 3 } }).encode(&conf);
    try node.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &.{
        .{ .index = 1, .term = 1, .kind = .noop },
        .{ .index = 2, .term = 1, .kind = .config, .data = conf[0..cl] },
    } } } });
    try testing.expect(node.isVoter(3));
    // A new leader that never had it overwrites index 2.
    try node.step(.{ .from = 2, .to = 1, .body = .{ .append_req = .{ .term = 2, .prev_log_index = 1, .prev_log_term = 1, .leader_commit = 0, .entries = &.{
        .{ .index = 2, .term = 2, .kind = .noop },
    } } } });
    try testing.expect(!node.isVoter(3));
    try testing.expectEqual(@as(usize, 3), node.membership().voters.len);
}

test "membership: a config entry naming an id past max_servers, or malformed, is dropped and counted" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .election_ticks = 10, .election_jitter_ticks = 0, .seed = 1 }, .{});
    defer node.deinit();
    var conf: [64]u8 = undefined;
    const cl = (Membership{ .voters = &.{ 0, 1, 2, 3 } }).encode(&conf);
    try node.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &.{
        .{ .index = 1, .term = 1, .kind = .config, .data = conf[0..cl] },
    } } } });
    try node.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &.{
        .{ .index = 1, .term = 1, .kind = .config, .data = "junk" },
    } } } });
    try testing.expectEqual(@as(u64, 2), node.malformed_dropped);
    try testing.expectEqual(@as(LogIndex, 0), node.lastIndex());
    try testing.expectEqual(@as(Term, 0), node.term);
}

// ── log compaction and InstallSnapshot (§7) ────────────────────────────────

test "compact: only an applied index above the snapshot; the entries go, their last term stays" {
    var c = try Cluster(3).init(testing.allocator);
    defer c.deinit();
    try settle(&c, 20);
    for ([_][]const u8{ "a", "b", "c" }) |b| _ = try c.nodes[0].?.propose(b);
    try settle(&c, 4);
    const n = &c.nodes[0].?;
    try testing.expectError(error.NotApplied, n.compact(n.applied + 1, ""));
    try testing.expectError(error.Compacted, n.compact(0, ""));
    const at = n.applied;
    const t = n.log.termAt(at).?;
    try c.compactAt(0);
    try testing.expectError(error.Compacted, n.compact(at, ""));
    try testing.expectEqual(@as(?Entry, null), n.entryAt(at));
    try testing.expectEqual(at, n.snapshot().?.index);
    try testing.expectEqual(t, n.snapshot().?.term);
    try testing.expectEqual(at, n.lastIndex());
    try testing.expectEqual(@as(usize, 0), c.disks[0].entries.items.len);
    // The cluster keeps going after it.
    _ = try n.propose("d");
    try settle(&c, 4);
    for (c.applied) |a| try testing.expectEqualStrings("d", a.items[a.items.len - 1]);
}

test "InstallSnapshot: a follower behind the leader's snapshot is sent it, installs it and catches up" {
    var c = try Cluster(3).init(testing.allocator);
    defer c.deinit();
    try settle(&c, 20);
    c.cut[2] = true;
    for ([_][]const u8{ "a", "b", "c", "d", "e" }) |b| _ = try c.nodes[0].?.propose(b);
    try settle(&c, 4);
    try c.compactAt(0);
    const snap_at = c.nodes[0].?.snapshot().?.index;
    _ = try c.nodes[0].?.propose("f");
    try settle(&c, 2);
    c.cut[2] = false;
    // Watch the snapshot arrive: the one sent while it was cut off is
    // presumed lost and sent again one election timeout later.
    var saw = false;
    for (0..16) |_| {
        for (0..3) |i| {
            try c.nodes[i].?.tick();
            try c.drain(@intCast(i));
        }
        for (c.net.items) |f| saw = saw or (f.to == 2 and f.bytes[0] == @backingInt(message.Tag.snapshot));
        try c.deliver();
    }
    try testing.expect(saw);
    const f = &c.nodes[2].?;
    try testing.expect(f.log.snap_index >= snap_at);
    try testing.expectEqual(c.nodes[0].?.lastIndex(), f.lastIndex());
    try testing.expectEqual(c.disks[2].snapIndex(), f.log.snap_index);
    // Its state machine came back from the image, then went on.
    try testing.expectEqual(c.applied[0].items.len, c.applied[2].items.len);
    for (c.applied[0].items, c.applied[2].items) |a, b| try testing.expectEqualStrings(a, b);
    // And it restarts from that disk alone.
    c.crash(2);
    try c.start(2);
    try settle(&c, 4);
    for (c.applied[0].items, c.applied[2].items) |a, b| try testing.expectEqualStrings(a, b);
    try testing.expectEqual(c.nodes[0].?.lastIndex(), c.nodes[2].?.lastIndex());
}

test "InstallSnapshot: a server added after compaction joins through the snapshot, membership included" {
    var c = try ClusterOf(4, 3).init(testing.allocator);
    defer c.deinit();
    try settle(&c, 20);
    for ([_][]const u8{ "a", "b", "c" }) |b| _ = try c.nodes[0].?.propose(b);
    try settle(&c, 4);
    _ = try c.nodes[0].?.proposeConfChange(&.{.{ .add_learner = 3 }});
    // The learner is cut off while the leader compacts past everything.
    c.cut[3] = true;
    try settle(&c, 4);
    _ = try c.nodes[0].?.propose("d");
    try settle(&c, 4);
    try c.compactAt(0);
    c.cut[3] = false;
    try settle(&c, 10);
    const n3 = &c.nodes[3].?;
    try testing.expect(n3.log.snap_index > 0);
    try testing.expect(n3.isMember(3) and !n3.isVoter(3));
    for (c.applied[0].items, c.applied[3].items) |a, b| try testing.expectEqualStrings(a, b);
}

test "InstallSnapshot receiver: stale term refused, an older snapshot acked at the commit index, a held entry fast-forwards" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .election_ticks = 10, .election_jitter_ticks = 0, .seed = 1 }, .{});
    defer node.deinit();
    var conf: [64]u8 = undefined;
    const cl = (Membership{ .voters = &.{ 0, 1, 2 } }).encode(&conf);
    const cb = conf[0..cl];
    try node.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 2, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 1, .entries = &.{
        .{ .index = 1, .term = 2, .kind = .noop },
        .{ .index = 2, .term = 2, .data = "x" },
        .{ .index = 3, .term = 2, .data = "y" },
    } } } });
    try testing.expectEqual(@as(LogIndex, 1), node.commit);
    var rd = try node.ready();
    _ = &rd;
    try node.advance();
    // A stale leader's snapshot: refused with our term.
    try node.step(.{ .from = 2, .to = 1, .body = .{ .snapshot = .{ .term = 1, .index = 9, .snap_term = 1, .conf = cb, .data = "" } } });
    // A snapshot no newer than the commit index: acked at the commit index.
    try node.step(.{ .from = 0, .to = 1, .body = .{ .snapshot = .{ .term = 2, .index = 1, .snap_term = 2, .conf = cb, .data = "" } } });
    // A snapshot whose last entry the log holds: commit fast-forwards, the log stays.
    try node.step(.{ .from = 0, .to = 1, .body = .{ .snapshot = .{ .term = 2, .index = 2, .snap_term = 2, .conf = cb, .data = "img" } } });
    try testing.expectEqual(@as(LogIndex, 2), node.commit);
    try testing.expectEqual(@as(LogIndex, 3), node.lastIndex());
    try testing.expectEqual(@as(LogIndex, 0), node.log.snap_index);
    rd = try node.ready();
    try testing.expectEqual(@as(?Snapshot, null), rd.snapshot);
    try testing.expectEqual(@as(usize, 3), rd.messages.len);
    const r0 = rd.messages[0].body.append_resp;
    try testing.expect(!r0.success and r0.term == 2);
    const r1 = rd.messages[1].body.append_resp;
    try testing.expect(r1.success and r1.index == 1);
    const r2 = rd.messages[2].body.append_resp;
    try testing.expect(r2.success and r2.index == 2);
    try testing.expectEqual(@as(usize, 1), rd.committed.len); // index 2
    try node.advance();
    // A snapshot past the log: installed, the whole log replaced.
    try node.step(.{ .from = 0, .to = 1, .body = .{ .snapshot = .{ .term = 3, .index = 7, .snap_term = 3, .conf = cb, .data = "img7" } } });
    try testing.expectEqual(@as(LogIndex, 7), node.lastIndex());
    try testing.expectEqual(@as(LogIndex, 7), node.commit);
    rd = try node.ready();
    try testing.expectEqualStrings("img7", rd.snapshot.?.data);
    try testing.expectEqual(@as(LogIndex, 7), rd.snapshot.?.index);
    try testing.expectEqual(@as(usize, 0), rd.entries.len);
    try testing.expectEqual(@as(usize, 0), rd.committed.len);
    try testing.expectEqual(@as(?LogIndex, null), rd.truncate_after);
    try node.advance();
    // An AppendEntries that starts inside the snapshot: the covered part is skipped.
    try node.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 3, .prev_log_index = 5, .prev_log_term = 3, .leader_commit = 8, .entries = &.{
        .{ .index = 6, .term = 3, .data = "6" },
        .{ .index = 7, .term = 3, .data = "7" },
        .{ .index = 8, .term = 3, .data = "8" },
    } } } });
    try testing.expectEqual(@as(LogIndex, 8), node.lastIndex());
    try testing.expectEqual(@as(LogIndex, 8), node.commit);
    rd = try node.ready();
    try testing.expectEqualStrings("8", rd.entries[0].data);
    try testing.expect(rd.messages[0].body.append_resp.success and rd.messages[0].body.append_resp.index == 8);
    try node.advance();
}

test "InstallSnapshot: while one is pending the follower gets keep-alives, and the snapshot again after an election timeout" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 2, .election_ticks = 4, .election_jitter_ticks = 0, .heartbeat_ticks = 1, .seed = 1 }, .{});
    defer node.deinit();
    for (0..4) |_| try node.tick();
    try node.step(.{ .from = 1, .to = 0, .body = .{ .vote_resp = .{ .term = 1, .granted = true } } });
    var rd = try node.ready();
    try node.advance();
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 1 } } });
    _ = try node.propose("a");
    rd = try node.ready();
    try node.advance();
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 2 } } });
    rd = try node.ready();
    try node.advance();
    try node.compact(2, "S");
    // The follower lost its log: it rejects with a hint below the snapshot.
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = false, .index = 0 } } });
    _ = &rd;
    rd = try node.ready();
    try testing.expectEqual(@as(usize, 0), rd.messages.len); // match 2 > hint: nothing moved
    try node.advance();
    node.match[1] = 0; // a follower that really lost it (restarted empty)
    node.next[1] = 1;
    try node.tick();
    rd = try node.ready();
    try testing.expectEqual(message.Tag.snapshot, std.meta.activeTag(rd.messages[0].body));
    try testing.expectEqualStrings("S", rd.messages[0].body.snapshot.data);
    try node.advance();
    for (0..3) |_| {
        try node.tick();
        rd = try node.ready();
        const a = rd.messages[0].body.append_req;
        try testing.expectEqual(@as(LogIndex, 0), a.prev_log_index);
        try testing.expectEqual(@as(usize, 0), a.entries.len);
        try node.advance();
    }
    try node.tick();
    rd = try node.ready();
    try testing.expectEqual(message.Tag.snapshot, std.meta.activeTag(rd.messages[0].body));
    try node.advance();
    // The ack ends it: replication from the log again.
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 2 } } });
    try testing.expectEqual(@as(LogIndex, 0), node.snap_pending[1]);
    _ = try node.propose("b");
    rd = try node.ready();
    try testing.expectEqualStrings("b", rd.messages[0].body.append_req.entries[0].data);
    try node.advance();
}

test "restore: a snapshot plus the entries after it, checked like the rest" {
    const gpa = testing.allocator;
    var conf: [64]u8 = undefined;
    const cl = (Membership{ .voters = &.{ 0, 1, 2 } }).encode(&conf);
    const sn: Snapshot = .{ .index = 5, .term = 2, .conf = conf[0..cl], .data = "img" };
    const cfg: Config = .{ .id = 1, .cluster_size = 3, .election_ticks = 10, .seed = 1 };
    var node = try Node.init(gpa, cfg, .{ .hard_state = .{ .term = 3 }, .snapshot = sn, .entries = &.{.{ .index = 6, .term = 3, .data = "x" }} });
    defer node.deinit();
    try testing.expectEqual(@as(LogIndex, 6), node.lastIndex());
    try testing.expectEqual(@as(LogIndex, 5), node.applied);
    try testing.expectEqual(@as(LogIndex, 5), node.commit);
    try testing.expectEqualStrings("x", node.entryAt(6).?.data);
    // Entries that do not start right after it, older than it, a snapshot
    // newer than the hard state, a membership past max_servers.
    try testing.expectError(error.InvalidRestore, Node.init(gpa, cfg, .{ .hard_state = .{ .term = 3 }, .snapshot = sn, .entries = &.{.{ .index = 5, .term = 3 }} }));
    try testing.expectError(error.InvalidRestore, Node.init(gpa, cfg, .{ .hard_state = .{ .term = 3 }, .snapshot = sn, .entries = &.{.{ .index = 6, .term = 1 }} }));
    try testing.expectError(error.InvalidRestore, Node.init(gpa, cfg, .{ .hard_state = .{ .term = 1 }, .snapshot = sn }));
    const big = (Membership{ .voters = &.{ 0, 1, 7 } }).encode(&conf);
    var bad = sn;
    bad.conf = conf[0..big];
    try testing.expectError(error.InvalidRestore, Node.init(gpa, cfg, .{ .hard_state = .{ .term = 3 }, .snapshot = bad }));
}

// ── whole-module mutation run, 2026-12: what it found unpinned ───────────────

fn joinConf(buf: []u8, m: Membership) []const u8 {
    return buf[0..m.encode(buf)];
}

fn grantVote(n: *Node, from: NodeId) !void {
    try n.step(.{ .from = from, .to = n.cfg.id, .body = .{ .vote_resp = .{ .term = n.term, .granted = true } } });
}

fn confCfg() Config {
    return .{ .id = 0, .cluster_size = 3, .max_servers = 6, .election_ticks = 2, .election_jitter_ticks = 0, .seed = 0 };
}

/// Drain, let node 1 acknowledge the whole log, drain again.
fn commitAll(n: *Node) !void {
    _ = try n.ready();
    try n.advance();
    try n.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = n.term, .success = true, .index = n.lastIndex() } } });
    _ = try n.ready();
    try n.advance();
}

/// Node 0 of {0,1,2} (ids up to 5), leader of term 1 with its no-op committed.
fn confLeader(gpa: Allocator) !Node {
    var n = try Node.init(gpa, confCfg(), .{});
    errdefer n.deinit();
    while (n.role != .candidate) try n.tick();
    try grantVote(&n, 1);
    try testing.expectEqual(Role.leader, n.role);
    try commitAll(&n);
    return n;
}

test "init: the exact edges of a config and of a restore" {
    const gpa = testing.allocator;
    const base: Config = .{ .id = 0, .cluster_size = 3, .seed = 0 };
    var c = base;
    c.cluster_size = 0;
    c.max_servers = 3;
    try testing.expectError(error.InvalidConfig, Node.init(gpa, c, .{}));
    c = base;
    c.heartbeat_ticks = 0;
    try testing.expectError(error.InvalidConfig, Node.init(gpa, c, .{}));
    c = base;
    c.max_append_entries = 0;
    try testing.expectError(error.InvalidConfig, Node.init(gpa, c, .{}));
    c = base;
    c.max_servers = max_servers_limit + 1;
    try testing.expectError(error.InvalidConfig, Node.init(gpa, c, .{}));
    c.max_servers = max_servers_limit;
    var ok = try Node.init(gpa, c, .{});
    ok.deinit();
    c = base;
    c.election_ticks = 10;
    c.election_jitter_ticks = std.math.maxInt(u32) - 10; // the largest jitter that cannot overflow
    ok = try Node.init(gpa, c, .{});
    ok.deinit();

    var conf: [64]u8 = undefined;
    const cb = joinConf(&conf, .{ .voters = &.{ 0, 1, 2 } });
    try testing.expectError(error.InvalidRestore, Node.init(gpa, base, .{ .hard_state = .{ .term = std.math.maxInt(u64) } }));
    try testing.expectError(error.InvalidRestore, Node.init(gpa, base, .{ .hard_state = .{ .term = 1, .voted_for = 3 } }));
    const no_index: Snapshot = .{ .index = 0, .term = 1, .conf = cb, .data = "" };
    try testing.expectError(error.InvalidRestore, Node.init(gpa, base, .{ .hard_state = .{ .term = 1 }, .snapshot = no_index }));
    const no_term: Snapshot = .{ .index = 5, .term = 0, .conf = cb, .data = "" };
    try testing.expectError(error.InvalidRestore, Node.init(gpa, base, .{ .hard_state = .{ .term = 1 }, .snapshot = no_term }));
    const bad_conf = [_]Entry{.{ .index = 1, .term = 1, .kind = .config, .data = "bad" }};
    try testing.expectError(error.InvalidRestore, Node.init(gpa, base, .{ .hard_state = .{ .term = 1 }, .entries = &bad_conf }));
    const falling = [_]Entry{ .{ .index = 1, .term = 2 }, .{ .index = 2, .term = 1 } };
    try testing.expectError(error.InvalidRestore, Node.init(gpa, base, .{ .hard_state = .{ .term = 2 }, .entries = &falling }));
}

test "isVoter and isMember are false past the last id" {
    var n = try Node.init(testing.allocator, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{});
    defer n.deinit();
    try testing.expect(n.isVoter(2) and n.isMember(2));
    try testing.expect(!n.isVoter(3) and !n.isMember(3));
}

test "the election timeout is redrawn within [election_ticks, election_ticks + jitter)" {
    var n = try Node.init(testing.allocator, .{ .id = 0, .cluster_size = 3, .election_ticks = 10, .election_jitter_ticks = 10, .seed = 7 }, .{});
    defer n.deinit();
    var lo: u32 = std.math.maxInt(u32);
    var hi: u32 = 0;
    for (0..64) |_| {
        n.resetElectionTimer();
        lo = @min(lo, n.election_timeout);
        hi = @max(hi, n.election_timeout);
    }
    try testing.expect(lo >= 10 and hi < 20);
    try testing.expect(hi > lo);
}

fn jointNode(gpa: Allocator) !Node {
    var conf: [64]u8 = undefined;
    const cb = joinConf(&conf, .{ .voters = &.{ 0, 3, 4 }, .voters_outgoing = &.{ 0, 1, 2 } });
    const ents = [_]Entry{.{ .index = 1, .term = 1, .kind = .config, .data = cb }};
    var cfg = confCfg();
    cfg.max_servers = 5;
    var n = try Node.init(gpa, cfg, .{ .hard_state = .{ .term = 1 }, .entries = &ents });
    errdefer n.deinit();
    while (n.role != .candidate) try n.tick();
    return n;
}

test "joint consensus election: a majority of C_new alone or of C_old alone never wins; both do" {
    const gpa = testing.allocator;
    // C_new = {0,3,4}, C_old = {0,1,2}.
    var a = try jointNode(gpa);
    defer a.deinit();
    try grantVote(&a, 3);
    try grantVote(&a, 4); // all of C_new, one of C_old
    try testing.expectEqual(Role.candidate, a.role);
    try grantVote(&a, 1); // now two of C_old as well
    try testing.expectEqual(Role.leader, a.role);

    var b = try jointNode(gpa);
    defer b.deinit();
    try grantVote(&b, 1);
    try grantVote(&b, 2); // all of C_old, none of C_new but ourselves: ids outside C_new do not count for it
    try testing.expectEqual(Role.candidate, b.role);
    try grantVote(&b, 3);
    try testing.expectEqual(Role.leader, b.role);
}

test "membership: refusals a leader owes (transfer under way, ids past the end, a voter demoted in joint consensus)" {
    const gpa = testing.allocator;
    var n = try confLeader(gpa);
    defer n.deinit();
    try n.transferLeadership(1);
    try testing.expectError(error.ProposalDropped, n.proposeConfChange(&.{.{ .add_voter = 3 }}));
    try n.transferLeadership(0); // cancels it
    try testing.expectError(error.InvalidConfChange, n.proposeConfChange(&.{.{ .add_learner = 6 }}));
    try testing.expectError(error.InvalidConfChange, n.proposeConfChange(&.{.{ .remove = 6 }}));
    // Demoting 1 while adding 3 is two voter changes (joint), and a demotion cannot ride in one.
    try testing.expectError(error.InvalidConfChange, n.proposeConfChange(&.{ .{ .add_learner = 1 }, .{ .add_voter = 3 } }));
    try testing.expect(!n.joint);
}

test "membership: removing a learner takes it out of the learners; a new peer starts with fresh progress, known ones keep theirs" {
    const gpa = testing.allocator;
    var n = try confLeader(gpa);
    defer n.deinit();
    _ = try n.proposeConfChange(&.{.{ .add_learner = 3 }});
    try commitAll(&n);
    try testing.expectEqual(@as(usize, 1), n.membership().learners.len);
    // Poke every kind of per-peer state, then add voter 4 (new); 3 (learner), 1 (voter), 5 (not a member) must keep theirs.
    n.match[3] = 1;
    n.next[3] = 2;
    n.match[5] = 1;
    n.next[5] = 2;
    const m1 = n.match[1];
    n.match[4] = 1;
    n.next[4] = 2;
    n.infl_count[4] = 2;
    n.infl_bytes[4] = 5;
    n.snap_pending[4] = 3;
    n.recent_active[4] = false;
    n.read_ack[4] = 8;
    const idx = try n.proposeConfChange(&.{.{ .add_voter = 4 }});
    try testing.expectEqual(idx, n.next[4]);
    try testing.expectEqual(@as(LogIndex, 0), n.match[4]);
    try testing.expectEqual(@as(u32, 0), n.infl_count[4]);
    try testing.expectEqual(@as(u64, 0), n.infl_bytes[4]);
    try testing.expectEqual(@as(LogIndex, 0), n.snap_pending[4]);
    try testing.expect(n.recent_active[4]);
    try testing.expectEqual(@as(u64, 0), n.read_ack[4]);
    try testing.expectEqual(m1, n.match[1]);
    try testing.expectEqual(@as(LogIndex, 1), n.match[3]);
    try testing.expectEqual(@as(LogIndex, 2), n.next[3]);
    try testing.expectEqual(@as(LogIndex, 1), n.match[5]);
    try testing.expectEqual(@as(LogIndex, 2), n.next[5]);
    try commitAll(&n);
    try n.step(.{ .from = 2, .to = 0, .body = .{ .append_resp = .{ .term = n.term, .success = true, .index = n.lastIndex() } } });
    _ = try n.proposeConfChange(&.{.{ .remove = 3 }});
    try testing.expectEqual(@as(usize, 0), n.membership().learners.len);
}

test "membership: a change whose entry cannot fit one AppendEntries is refused, one that just fits is taken" {
    const gpa = testing.allocator;
    var cfg = confCfg();
    cfg.cluster_size = 1;
    cfg.max_servers = 4;
    cfg.max_append_bytes = Message.entry_header_len + 20;
    var n = try Node.init(gpa, cfg, .{});
    defer n.deinit();
    while (n.role != .leader) try n.tick();
    _ = try n.ready();
    try n.advance();
    // {0,1,2} + C_old {0} = 12 + 4 * 4 = 28 bytes > 20; {0,1} = 12 + 8 = 20.
    try testing.expectError(error.EntryTooLarge, n.proposeConfChange(&.{ .{ .add_voter = 1 }, .{ .add_voter = 2 } }));
    _ = try n.proposeConfChange(&.{.{ .add_voter = 1 }});
}

test "transferLeadership: a follower tells an unknown target from its own non-leadership" {
    var n = try Node.init(testing.allocator, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{});
    defer n.deinit();
    try testing.expectError(error.InvalidTarget, n.transferLeadership(3));
    try testing.expectError(error.NotLeader, n.transferLeadership(1));
}

test "step: a frame for someone else or from one past the last id is dropped and counted" {
    var n = try Node.init(testing.allocator, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{});
    defer n.deinit();
    const vr: message.Body = .{ .vote_req = .{ .term = 9, .last_log_index = 0, .last_log_term = 0 } };
    try n.step(.{ .from = 1, .to = 2, .body = vr });
    try n.step(.{ .from = 3, .to = 0, .body = vr });
    try testing.expectEqual(@as(u64, 2), n.malformed_dropped);
    try testing.expectEqual(@as(Term, 0), n.term);
    // A snapshot whose membership names an id this node cannot hold is dropped before it is adopted.
    var conf: [64]u8 = undefined;
    const cb = joinConf(&conf, .{ .voters = &.{ 0, 1, 5 } });
    try n.step(.{ .from = 1, .to = 0, .body = .{ .snapshot = .{ .term = 2, .index = 4, .snap_term = 2, .conf = cb, .data = "" } } });
    try testing.expectEqual(@as(u64, 3), n.malformed_dropped);
    try testing.expectEqual(@as(Term, 0), n.term);
    try testing.expectEqual(@as(LogIndex, 0), n.log.snap_index);
}

test "hasReady: a step-down that moves only the term still has a Ready to persist" {
    var n = try testLeader(testing.allocator, 0);
    defer n.deinit();
    try n.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 2, .success = false, .index = 0 } } });
    try testing.expectEqual(Role.follower, n.role);
    try testing.expect(n.hasReady());
    const rd = try n.ready();
    try testing.expectEqual(@as(Term, 2), rd.hard_state.?.term);
    try n.advance();
}

test "learners are asked for neither pre-votes nor read probes" {
    const gpa = testing.allocator;
    var conf: [64]u8 = undefined;
    const cb = joinConf(&conf, .{ .voters = &.{ 0, 1, 2 }, .learners = &.{3} });
    const ents = [_]Entry{.{ .index = 1, .term = 1, .kind = .config, .data = cb }};
    var cfg = confCfg();
    cfg.max_servers = 4;
    cfg.pre_vote = true;
    var pv = try Node.init(gpa, cfg, .{ .hard_state = .{ .term = 1 }, .entries = &ents });
    defer pv.deinit();
    while (pv.role != .pre_candidate) try pv.tick();
    var to_learner: usize = 0;
    var to_voters: usize = 0;
    for (pv.msgs.items) |m| {
        if (m.body != .pre_vote_req) continue;
        if (m.to == 3) to_learner += 1 else to_voters += 1;
    }
    try testing.expectEqual(@as(usize, 0), to_learner);
    try testing.expectEqual(@as(usize, 2), to_voters);

    cfg.pre_vote = false;
    var n = try Node.init(gpa, cfg, .{ .hard_state = .{ .term = 1 }, .entries = &ents });
    defer n.deinit();
    while (n.role != .candidate) try n.tick();
    try grantVote(&n, 1);
    try commitAll(&n);
    try n.readIndex(7);
    var probes: usize = 0;
    for (n.msgs.items) |m| {
        if (m.body != .read_req) continue;
        try testing.expect(m.to != 3);
        probes += 1;
    }
    try testing.expectEqual(@as(usize, 2), probes);
}

test "CheckQuorum lease: a request at OUR term inside the lease is still answered; a same-term pre-vote with no leader and no vote is granted" {
    const gpa = testing.allocator;
    var cfg = pvCfg(1);
    cfg.check_quorum = true;
    var n = try Node.init(gpa, cfg, .{});
    defer n.deinit();
    try n.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &.{} } } });
    var from = n.msgs.items.len;
    try n.step(.{ .from = 2, .to = 1, .body = .{ .pre_vote_req = .{ .term = 1, .last_log_index = 0, .last_log_term = 0 } } });
    try testing.expect(!(try lastPreVoteResp(&n, from)).granted);
    from = n.msgs.items.len;
    try n.step(.{ .from = 2, .to = 1, .body = .{ .vote_req = .{ .term = 1, .last_log_index = 0, .last_log_term = 0 } } });
    try testing.expectEqual(@as(usize, 1), countTag(&n, from, .vote_resp));

    var f = try Node.init(gpa, pvCfg(1), .{ .hard_state = .{ .term = 1 } });
    defer f.deinit();
    from = f.msgs.items.len;
    try f.step(.{ .from = 0, .to = 1, .body = .{ .pre_vote_req = .{ .term = 1, .last_log_index = 0, .last_log_term = 0 } } });
    try testing.expect((try lastPreVoteResp(&f, from)).granted);
}

test "timeout_now: a learner never campaigns" {
    var conf: [64]u8 = undefined;
    const cb = joinConf(&conf, .{ .voters = &.{ 0, 1, 2 }, .learners = &.{3} });
    const ents = [_]Entry{.{ .index = 1, .term = 1, .kind = .config, .data = cb }};
    var cfg = confCfg();
    cfg.id = 3;
    cfg.max_servers = 4;
    var n = try Node.init(testing.allocator, cfg, .{ .hard_state = .{ .term = 1 }, .entries = &ents });
    defer n.deinit();
    try n.step(.{ .from = 0, .to = 3, .body = .{ .timeout_now = .{ .term = 1 } } });
    try testing.expectEqual(Role.follower, n.role);
    try testing.expectEqual(@as(Term, 1), n.term);
}

test "becomeLeader: nothing of an earlier candidacy or leadership survives, and the leader's own durable log counts at once" {
    const gpa = testing.allocator;
    const ents = [_]Entry{ .{ .index = 1, .term = 1 }, .{ .index = 2, .term = 1 } };
    var n = try Node.init(gpa, confCfg(), .{ .hard_state = .{ .term = 1 }, .entries = &ents });
    defer n.deinit();
    while (n.role != .candidate) try n.tick();
    n.snap_pending[1] = 9;
    n.read_ack[1] = 9;
    n.read_seq = 9;
    try n.reads.append(gpa, .{ .ctx = 1, .index = 0, .seq = 0 });
    try grantVote(&n, 1);
    try testing.expectEqual(Role.leader, n.role);
    try testing.expectEqual(@as(LogIndex, 0), n.snap_pending[1]);
    try testing.expectEqual(@as(u64, 0), n.read_ack[1]);
    try testing.expectEqual(@as(u64, 0), n.read_seq);
    try testing.expectEqual(@as(usize, 0), n.reads.items.len);
    try testing.expectEqual(@as(LogIndex, 2), n.match[0]);
}

test "a follower: a same-term leader keeps its vote, a higher term forgets the leader, a same-term vote is persisted, a stale request gets our term" {
    const gpa = testing.allocator;
    var n = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .seed = 1 }, .{});
    defer n.deinit();
    const hb: message.AppendReq = .{ .term = 5, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &.{} };
    try n.step(.{ .from = 2, .to = 1, .body = .{ .vote_req = .{ .term = 5, .last_log_index = 0, .last_log_term = 0 } } });
    try testing.expectEqual(@as(NodeId, 2), n.voted_for);
    try n.step(.{ .from = 2, .to = 1, .body = .{ .append_req = hb } });
    try testing.expectEqual(@as(NodeId, 2), n.voted_for); // the leader of OUR term is not a new ballot
    var from = n.msgs.items.len;
    try n.step(.{ .from = 0, .to = 1, .body = .{ .vote_req = .{ .term = 5, .last_log_index = 0, .last_log_term = 0 } } });
    try testing.expect(!n.msgs.items[from].body.vote_resp.granted);
    try testing.expectEqual(@as(NodeId, 2), n.leader);
    try n.step(.{ .from = 0, .to = 1, .body = .{ .vote_req = .{ .term = 6, .last_log_index = 0, .last_log_term = 0 } } });
    try testing.expectEqual(no_vote, n.leader);
    // A same-term grant changes votedFor, so it must reach the caller's disk.
    var m = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .seed = 1 }, .{});
    defer m.deinit();
    try m.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &.{} } } });
    _ = try m.ready();
    try m.advance();
    try m.step(.{ .from = 2, .to = 1, .body = .{ .vote_req = .{ .term = 1, .last_log_index = 0, .last_log_term = 0 } } });
    const rd = try m.ready();
    try testing.expectEqual(@as(NodeId, 2), rd.hard_state.?.voted_for);
    try m.advance();
    // A stale request is answered with our term.
    var s = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .seed = 1 }, .{ .hard_state = .{ .term = 3 } });
    defer s.deinit();
    from = s.msgs.items.len;
    try s.step(.{ .from = 2, .to = 1, .body = .{ .vote_req = .{ .term = 1, .last_log_index = 0, .last_log_term = 0 } } });
    const r = s.msgs.items[from].body.vote_resp;
    try testing.expect(!r.granted);
    try testing.expectEqual(@as(Term, 3), r.term);
}

test "truncation: a cut at the persisted end deletes nothing on disk; several cuts report the lowest" {
    const gpa = testing.allocator;
    var n = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .seed = 1 }, .{});
    defer n.deinit();
    const e1 = [_]Entry{ .{ .index = 1, .term = 1 }, .{ .index = 2, .term = 1 }, .{ .index = 3, .term = 1 } };
    try n.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &e1 } } });
    _ = try n.ready();
    try n.advance(); // 1..3 persisted
    // 4 arrives (not persisted yet), then a newer leader overwrites it: the cut is AT the persisted end.
    try n.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 3, .prev_log_term = 1, .leader_commit = 0, .entries = &.{.{ .index = 4, .term = 1 }} } } });
    try n.step(.{ .from = 2, .to = 1, .body = .{ .append_req = .{ .term = 2, .prev_log_index = 3, .prev_log_term = 1, .leader_commit = 0, .entries = &.{.{ .index = 4, .term = 2 }} } } });
    var rd = try n.ready();
    try testing.expectEqual(@as(?LogIndex, null), rd.truncate_after);
    try n.advance(); // 1..4 persisted
    // Two cuts before the next Ready: to 1, then to 0.
    try n.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 3, .prev_log_index = 1, .prev_log_term = 1, .leader_commit = 0, .entries = &.{.{ .index = 2, .term = 3 }} } } });
    try n.step(.{ .from = 2, .to = 1, .body = .{ .append_req = .{ .term = 4, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &.{.{ .index = 1, .term = 4 }} } } });
    rd = try n.ready();
    try testing.expectEqual(@as(?LogIndex, 0), rd.truncate_after);
    try n.advance();
}

test "heartbeats come every heartbeat_ticks, counted from the last broadcast" {
    const gpa = testing.allocator;
    var cfg = confCfg();
    cfg.election_ticks = 10;
    cfg.heartbeat_ticks = 3;
    var n = try Node.init(gpa, cfg, .{});
    defer n.deinit();
    while (n.role != .candidate) try n.tick();
    try grantVote(&n, 1);
    _ = try n.ready();
    try n.advance();
    try n.tick();
    try n.tick();
    try testing.expectEqual(@as(usize, 0), countTag(&n, 0, .append_req));
    try n.tick();
    try testing.expect(countTag(&n, 0, .append_req) > 0);
    _ = try n.ready();
    try n.advance();
    try n.tick();
    try testing.expectEqual(@as(usize, 0), countTag(&n, 0, .append_req));
}

test "readIndex: an echo from an older term settles nothing; an echo is activity for CheckQuorum; a late lower echo never lowers a peer's ack" {
    const gpa = testing.allocator;
    var n = try testLeader(gpa, 0);
    defer n.deinit();
    try ackAll(&n, 1);
    try n.readIndex(5);
    try n.step(.{ .from = 1, .to = 0, .body = .{ .read_resp = .{ .term = 0, .seq = 1 } } });
    try testing.expectEqual(@as(usize, 0), n.read_out.items.len);

    var cfg = confCfg();
    cfg.election_ticks = 4;
    cfg.check_quorum = true;
    var q = try Node.init(gpa, cfg, .{});
    defer q.deinit();
    while (q.role != .candidate) try q.tick();
    try grantVote(&q, 1);
    try commitAll(&q);
    try q.readIndex(1);
    for (0..4) |_| try q.tick(); // the ack of the no-op carries this period
    try testing.expectEqual(Role.leader, q.role);
    try q.step(.{ .from = 1, .to = 0, .body = .{ .read_resp = .{ .term = q.term, .seq = 1 } } });
    for (0..4) |_| try q.tick(); // only the read echo is heard from in this one
    try testing.expectEqual(Role.leader, q.role);

    // Five servers: a quorum is three. Acks: 1 echoes 2, then late 1; 2 echoes 2.
    var f = confCfg();
    f.cluster_size = 5;
    var l = try Node.init(gpa, f, .{});
    defer l.deinit();
    while (l.role != .candidate) try l.tick();
    try grantVote(&l, 1);
    try grantVote(&l, 2);
    try testing.expectEqual(Role.leader, l.role);
    _ = try l.ready();
    try l.advance();
    try ackAll(&l, 1);
    try ackAll(&l, 2);
    _ = try l.ready();
    try l.advance();
    try l.readIndex(1);
    try l.readIndex(2);
    try l.step(.{ .from = 1, .to = 0, .body = .{ .read_resp = .{ .term = l.term, .seq = 2 } } });
    try l.step(.{ .from = 1, .to = 0, .body = .{ .read_resp = .{ .term = l.term, .seq = 1 } } });
    try l.step(.{ .from = 2, .to = 0, .body = .{ .read_resp = .{ .term = l.term, .seq = 2 } } });
    try testing.expectEqual(@as(usize, 2), l.read_out.items.len);
}

test "a message queued for a peer keeps its entry bytes when a later step truncates the leader's log" {
    var n = try testLeader(testing.allocator, 0);
    defer n.deinit();
    _ = try n.propose("data1");
    try n.tick(); // heartbeat: AppendEntries with the no-op and "data1"
    try n.step(.{ .from = 2, .to = 0, .body = .{ .append_req = .{ .term = 2, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &.{.{ .index = 1, .term = 2, .kind = .noop }} } } });
    var seen = false;
    for (n.msgs.items) |m| {
        if (m.body != .append_req or m.to != 1) continue;
        for (m.body.append_req.entries) |e| if (e.index == 2) {
            seen = true;
            try testing.expectEqualStrings("data1", e.data);
        };
    }
    try testing.expect(seen);
}

test "sendSnapshot: starts a fresh pending period and an empty window" {
    var n = try testLeader(testing.allocator, 0);
    defer n.deinit();
    n.infl_bytes[1] = 100;
    n.infl_count[1] = 2;
    n.snap_age[1] = 7;
    try n.sendSnapshot(1);
    try testing.expectEqual(@as(u64, 0), n.infl_bytes[1]);
    try testing.expectEqual(@as(u32, 0), n.infl_count[1]);
    try testing.expectEqual(@as(u32, 0), n.snap_age[1]);
}

test "InstallSnapshot receiver: a snapshot below or at the commit index neither lowers it nor replaces held entries" {
    const gpa = testing.allocator;
    var conf: [64]u8 = undefined;
    const cb = joinConf(&conf, .{ .voters = &.{ 0, 1, 2 } });
    var n = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .election_ticks = 10, .election_jitter_ticks = 0, .seed = 1 }, .{});
    defer n.deinit();
    const es = [_]Entry{ .{ .index = 1, .term = 2 }, .{ .index = 2, .term = 2 }, .{ .index = 3, .term = 2 } };
    try n.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 2, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 3, .entries = &es } } });
    try testing.expectEqual(@as(LogIndex, 3), n.commit);
    _ = try n.ready();
    try n.advance();
    var from = n.msgs.items.len;
    try n.step(.{ .from = 0, .to = 1, .body = .{ .snapshot = .{ .term = 2, .index = 2, .snap_term = 2, .conf = cb, .data = "" } } });
    try testing.expectEqual(@as(LogIndex, 3), n.commit);
    var r = n.msgs.items[from].body.append_resp;
    try testing.expect(r.success);
    try testing.expectEqual(@as(LogIndex, 3), r.index);
    // At the commit index, with a term the committed entry does not have: ignored, never installed.
    from = n.msgs.items.len;
    try n.step(.{ .from = 0, .to = 1, .body = .{ .snapshot = .{ .term = 2, .index = 3, .snap_term = 1, .conf = cb, .data = "" } } });
    try testing.expectEqual(@as(LogIndex, 3), n.lastIndex());
    try testing.expectEqual(@as(LogIndex, 0), n.log.snap_index);
    r = n.msgs.items[from].body.append_resp;
    try testing.expectEqual(@as(LogIndex, 3), r.index);
}

test "InstallSnapshot receiver: the sender becomes the leader, and the snapshot replaces a pending truncation" {
    const gpa = testing.allocator;
    var conf: [64]u8 = undefined;
    const cb = joinConf(&conf, .{ .voters = &.{ 0, 1, 2 } });
    var n = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .election_ticks = 10, .election_jitter_ticks = 0, .seed = 1 }, .{});
    defer n.deinit();
    const es = [_]Entry{ .{ .index = 1, .term = 1 }, .{ .index = 2, .term = 1 }, .{ .index = 3, .term = 1 } };
    try n.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &es } } });
    _ = try n.ready();
    try n.advance();
    try n.step(.{ .from = 2, .to = 1, .body = .{ .append_req = .{ .term = 2, .prev_log_index = 1, .prev_log_term = 1, .leader_commit = 0, .entries = &.{.{ .index = 2, .term = 2 }} } } });
    try n.step(.{ .from = 0, .to = 1, .body = .{ .snapshot = .{ .term = 3, .index = 9, .snap_term = 3, .conf = cb, .data = "img" } } });
    try testing.expectEqual(@as(NodeId, 0), n.leader);
    const rd = try n.ready();
    try testing.expect(rd.snapshot != null);
    try testing.expectEqual(@as(?LogIndex, null), rd.truncate_after);
    try n.advance();
}

test "AppendEntries starting at or inside a snapshot is checked against the snapshot's own term" {
    const gpa = testing.allocator;
    var conf: [64]u8 = undefined;
    const cb = joinConf(&conf, .{ .voters = &.{ 0, 1, 2 } });
    const sn: Snapshot = .{ .index = 3, .term = 2, .conf = cb, .data = "img" };
    var n = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .election_ticks = 10, .election_jitter_ticks = 0, .seed = 1 }, .{ .hard_state = .{ .term = 2 }, .snapshot = sn });
    defer n.deinit();
    // prev == the snapshot's last index but with another term: a mismatch, refused.
    var from = n.msgs.items.len;
    try n.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 2, .prev_log_index = 3, .prev_log_term = 1, .leader_commit = 0, .entries = &.{} } } });
    try testing.expect(!n.msgs.items[from].body.append_resp.success);
    // prev below it, with the term the leader had THERE: the covered entries are skipped and the rest checked against the snapshot.
    from = n.msgs.items.len;
    const es = [_]Entry{ .{ .index = 2, .term = 2 }, .{ .index = 3, .term = 2 }, .{ .index = 4, .term = 2 } };
    try n.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 2, .prev_log_index = 1, .prev_log_term = 1, .leader_commit = 0, .entries = &es } } });
    const r = n.msgs.items[from].body.append_resp;
    try testing.expect(r.success);
    try testing.expectEqual(@as(LogIndex, 4), r.index);
}

test "a stale AppendEntries is refused with our term; a follower ignores an AppendEntries response" {
    const gpa = testing.allocator;
    var n = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .seed = 1 }, .{ .hard_state = .{ .term = 3 } });
    defer n.deinit();
    try n.step(.{ .from = 0, .to = 1, .body = .{ .append_req = .{ .term = 1, .prev_log_index = 0, .prev_log_term = 0, .leader_commit = 0, .entries = &.{} } } });
    const r = n.msgs.items[0].body.append_resp;
    try testing.expect(!r.success);
    try testing.expectEqual(@as(Term, 3), r.term);

    const ents = [_]Entry{ .{ .index = 1, .term = 1 }, .{ .index = 2, .term = 1 } };
    var f = try Node.init(gpa, .{ .id = 1, .cluster_size = 3, .seed = 1 }, .{ .hard_state = .{ .term = 1 }, .entries = &ents });
    defer f.deinit();
    f.match[0] = 2;
    f.match[1] = 2;
    try f.step(.{ .from = 2, .to = 1, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 2 } } });
    try testing.expectEqual(@as(LogIndex, 0), f.commit);
    try testing.expectEqual(@as(LogIndex, 0), f.match[2]);
}

test "an ack never lowers nextIndex below what is in flight; a hint resumes after the leader's own last entry of that term" {
    const gpa = testing.allocator;
    var n = try testLeader(gpa, 0);
    defer n.deinit();
    n.next[1] = 10;
    try n.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 1, .success = true, .index = 1 } } });
    try testing.expectEqual(@as(LogIndex, 1), n.match[1]);
    try testing.expectEqual(@as(LogIndex, 10), n.next[1]);

    const ents = [_]Entry{ .{ .index = 1, .term = 1 }, .{ .index = 2, .term = 1 }, .{ .index = 3, .term = 2 } };
    var l = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .election_ticks = 2, .election_jitter_ticks = 0, .seed = 0 }, .{ .hard_state = .{ .term = 3 }, .entries = &ents });
    defer l.deinit();
    l.role = .leader;
    l.leader = 0;
    l.next[1] = 4;
    try l.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = 3, .success = false, .index = 0, .conflict_term = 1, .conflict_index = 1 } } });
    try testing.expectEqual(@as(LogIndex, 3), l.next[1]); // after our entry 2, the last of term 1
}

test "firstIndexOfTerm and lastIndexOfTerm find the edges of a term" {
    const gpa = testing.allocator;
    const ents = [_]Entry{
        .{ .index = 1, .term = 1 }, .{ .index = 2, .term = 1 }, .{ .index = 3, .term = 2 }, .{ .index = 4, .term = 2 },
        .{ .index = 5, .term = 2 }, .{ .index = 6, .term = 4 }, .{ .index = 7, .term = 4 },
    };
    var n = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{ .hard_state = .{ .term = 4 }, .entries = &ents });
    defer n.deinit();
    try testing.expectEqual(@as(?LogIndex, 2), n.lastIndexOfTerm(1));
    try testing.expectEqual(@as(?LogIndex, 5), n.lastIndexOfTerm(2));
    try testing.expectEqual(@as(?LogIndex, null), n.lastIndexOfTerm(3));
    try testing.expectEqual(@as(?LogIndex, 7), n.lastIndexOfTerm(4));
    try testing.expectEqual(@as(?LogIndex, null), n.lastIndexOfTerm(5));
    try testing.expectEqual(@as(?LogIndex, null), n.lastIndexOfTerm(0));
    try testing.expectEqual(@as(LogIndex, 6), n.firstIndexOfTerm(7, 4));
    try testing.expectEqual(@as(LogIndex, 3), n.firstIndexOfTerm(5, 2));
    try testing.expectEqual(@as(LogIndex, 1), n.firstIndexOfTerm(2, 1));
    const one = [_]Entry{.{ .index = 1, .term = 1 }};
    var s = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{ .hard_state = .{ .term = 1 }, .entries = &one });
    defer s.deinit();
    try testing.expectEqual(@as(?LogIndex, 1), s.lastIndexOfTerm(1));
}

test "streaming: an ack that leaves exactly one entry unsent sends it at once" {
    const gpa = testing.allocator;
    var n = try Node.init(gpa, .{ .id = 0, .cluster_size = 2, .max_append_entries = 1, .election_ticks = 2, .election_jitter_ticks = 0, .seed = 0 }, .{});
    defer n.deinit();
    while (n.role != .candidate) try n.tick();
    try grantVote(&n, 1);
    _ = try n.propose("a");
    _ = try n.propose("b");
    _ = try n.ready();
    try n.advance();
    try n.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = n.term, .success = true, .index = 1 } } });
    const from = n.msgs.items.len;
    try n.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = n.term, .success = true, .index = 2 } } });
    var sent: usize = 0;
    for (n.msgs.items[from..]) |m| {
        if (m.body != .append_req) continue;
        try testing.expectEqual(@as(LogIndex, 2), m.body.append_req.prev_log_index);
        try testing.expectEqual(@as(usize, 1), m.body.append_req.entries.len);
        sent += 1;
    }
    try testing.expectEqual(@as(usize, 1), sent);
}

test "joint consensus: a leader inherits a committed joint entry but leaves it only once its own no-op commits, keeping the learners" {
    const gpa = testing.allocator;
    var conf: [64]u8 = undefined;
    const cb = joinConf(&conf, .{ .voters = &.{ 0, 1 }, .voters_outgoing = &.{ 0, 2 }, .learners = &.{3} });
    const ents = [_]Entry{.{ .index = 1, .term = 1, .kind = .config, .data = cb }};
    var cfg = confCfg();
    cfg.max_servers = 4;
    var n = try Node.init(gpa, cfg, .{ .hard_state = .{ .term = 1 }, .entries = &ents, .applied = 1 });
    defer n.deinit();
    while (n.role != .candidate) try n.tick();
    try grantVote(&n, 1);
    try testing.expectEqual(Role.candidate, n.role); // C_old {0,2} has only us
    try grantVote(&n, 2);
    try testing.expectEqual(Role.leader, n.role);
    _ = try n.ready();
    try n.advance();
    try testing.expect(n.joint);
    try testing.expectEqual(@as(LogIndex, 2), n.lastIndex()); // the no-op only: no leave entry yet
    try n.step(.{ .from = 1, .to = 0, .body = .{ .append_resp = .{ .term = n.term, .success = true, .index = 2 } } });
    try n.step(.{ .from = 2, .to = 0, .body = .{ .append_resp = .{ .term = n.term, .success = true, .index = 2 } } });
    try testing.expect(!n.joint);
    try testing.expectEqual(@as(LogIndex, 3), n.lastIndex());
    const m = n.membership();
    try testing.expectEqualSlices(NodeId, &.{ 0, 1 }, m.voters);
    try testing.expectEqualSlices(NodeId, &.{3}, m.learners);
}

test "a leader removed from the membership steps down once the change commits, and forgets it led" {
    const gpa = testing.allocator;
    var conf: [64]u8 = undefined;
    const cb = joinConf(&conf, .{ .voters = &.{ 1, 2 } });
    const ents = [_]Entry{.{ .index = 1, .term = 1, .kind = .config, .data = cb }};
    var n = try Node.init(gpa, confCfg(), .{ .hard_state = .{ .term = 1 }, .entries = &ents, .applied = 1 });
    defer n.deinit();
    n.role = .leader;
    n.leader = 0;
    try n.maybeCommit();
    try testing.expectEqual(Role.follower, n.role);
    try testing.expectEqual(no_vote, n.leader);
}

test "fingerprint covers an entry's position, term, kind and bytes" {
    const base: Entry = .{ .index = 1, .term = 1, .kind = .command, .data = "a" };
    const f = fingerprint(base);
    try testing.expectEqual(f, fingerprint(base));
    var e = base;
    e.index = 2;
    try testing.expect(fingerprint(e) != f);
    e = base;
    e.term = 2;
    try testing.expect(fingerprint(e) != f);
    e = base;
    e.kind = .noop;
    try testing.expect(fingerprint(e) != f);
    e = base;
    e.data = "b";
    try testing.expect(fingerprint(e) != f);
}

// ── No-panic sweep: indexes from outside, allocation failure at election ──────

test "step drops a message whose log index is past types.max_log_index" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{});
    defer node.deinit();
    var conf: [24]u8 = undefined;
    const conf_len = (message.Membership{ .voters = &.{ 0, 1, 2 } }).encode(&conf);
    try node.step(.{ .from = 1, .to = 0, .body = .{ .snapshot = .{
        .term = 2,
        .index = std.math.maxInt(LogIndex),
        .snap_term = 1,
        .conf = conf[0..conf_len],
        .data = "",
    } } });
    try node.step(.{ .from = 1, .to = 0, .body = .{ .append_req = .{
        .term = 2,
        .prev_log_index = std.math.maxInt(LogIndex),
        .prev_log_term = 1,
        .leader_commit = 0,
        .entries = &.{},
    } } });
    try testing.expectEqual(@as(u64, 2), node.malformed_dropped);
    try testing.expectEqual(@as(LogIndex, 0), node.lastIndex());
    _ = try node.ready();
    try node.advance();
}

test "restore refuses a snapshot index past types.max_log_index" {
    const gpa = testing.allocator;
    var conf: [24]u8 = undefined;
    const conf_len = (message.Membership{ .voters = &.{ 0, 1, 2 } }).encode(&conf);
    try testing.expectError(error.InvalidRestore, Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 0 }, .{
        .hard_state = .{ .term = 2 },
        .snapshot = .{ .index = std.math.maxInt(LogIndex), .term = 1, .conf = conf[0..conf_len], .data = "" },
    }));
}

test "a node that cannot append its no-op does not become leader" {
    var failing = std.testing.FailingAllocator.init(testing.allocator, .{});
    var node = try Node.init(failing.allocator(), .{ .id = 0, .cluster_size = 3, .election_ticks = 2, .election_jitter_ticks = 0, .seed = 0 }, .{});
    defer node.deinit();
    for (0..2) |_| try node.tick();
    try testing.expectEqual(Role.candidate, node.role);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    const vote = Message{ .from = 1, .to = 0, .body = .{ .vote_resp = .{ .term = 1, .granted = true } } };
    try testing.expectError(error.OutOfMemory, node.step(vote));
    try testing.expectEqual(Role.candidate, node.role);
    // With memory back, the next grant elects it.
    failing.fail_index = std.math.maxInt(usize);
    failing.resize_fail_index = std.math.maxInt(usize);
    try node.step(vote);
    try testing.expectEqual(Role.leader, node.role);
    try testing.expectEqual(@as(LogIndex, 1), node.lastIndex());
}

test "a snapshot image past the wire's u32 length is refused by compact and by init" {
    if (@bitSizeOf(usize) > 32) {
        const gpa = testing.allocator;
        var byte: u8 = 0;
        // Never read: both checks look at the length alone.
        const huge: []const u8 = @as([*]const u8, @ptrCast(&byte))[0 .. max_snapshot_len + 1];

        var c = try Cluster(3).init(gpa);
        defer c.deinit();
        try settle(&c, 20);
        _ = try c.nodes[0].?.propose("a");
        try settle(&c, 4);
        const n = &c.nodes[0].?;
        try testing.expectError(error.SnapshotTooLarge, n.compact(n.applied, huge));
        try testing.expectEqual(@as(?Snapshot, null), n.snapshot());

        try n.compact(n.applied, "img");
        var sn = n.snapshot().?;
        sn.data = @constCast(huge);
        try testing.expectError(error.InvalidRestore, Node.init(gpa, .{ .id = 0, .cluster_size = 3, .seed = 1 }, .{
            .hard_state = .{ .term = n.term, .voted_for = 0 },
            .snapshot = sn,
            .applied = sn.index,
        }));
    }
}

test "reads that cannot all be settled are not reported twice" {
    const gpa = testing.allocator;
    var node = try Node.init(gpa, .{ .id = 0, .cluster_size = 1, .election_ticks = 3, .election_jitter_ticks = 0, .seed = 1 }, .{});
    defer node.deinit();
    const count = 1000;
    for (0..count) |i| try node.reads.append(gpa, .{ .ctx = i, .index = 1, .seq = 0 });

    // One allocation succeeds, the next fails.
    var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 1, .resize_fail_index = 0 });
    node.gpa = fa.allocator();
    const first = node.settleReads();
    node.gpa = gpa;
    try first;
    try testing.expectEqual(@as(usize, count), node.read_out.items.len + node.reads.items.len);
    try testing.expectEqual(@as(usize, count), node.read_out.items.len);
    node.reads.clearRetainingCapacity();
}
