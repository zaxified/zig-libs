// SPDX-License-Identifier: MIT

//! The fleet: N simulated devices, one injected clock, one event queue, one
//! seed — and therefore one reproducible trace.
//!
//! Everything that could make two runs differ is either injected or seeded:
//!
//!   - **time** comes only from `advance(to_ms)`; nothing here reads a clock;
//!   - **randomness** comes from two `std.Random.DefaultPrng` streams derived
//!     from `Options.seed` (one for link mechanics, one for signal drivers) so
//!     that adding a signal cannot perturb packet loss, and vice versa;
//!   - **order** is the total order `(time, insertion sequence)`, and the
//!     sequence counter is bumped at insertion, which happens in a fixed order;
//!   - **memory** is a fixed pool, so an allocator that hands back different
//!     addresses cannot change behaviour.
//!
//! There are no threads and no sockets here. A harness feeds frames in with
//! `submit`, advances the clock, and reads the frames the fleet wants to send
//! back out of `outbound()`. The TCP/UDP binding in `tcp.zig` is the only thing
//! in this module that knows what a socket is.

const std = @import("std");
const Allocator = std.mem.Allocator;

const netsim = @import("netsim");
const node_mod = @import("node.zig");
const drivers = @import("drivers.zig");

pub const Node = node_mod.Node;
pub const NodeId = node_mod.NodeId;
pub const Time = node_mod.Time;
pub const Protocol = node_mod.Protocol;
pub const Framing = node_mod.Framing;
pub const Control = node_mod.Control;
pub const Signal = drivers.Signal;

// ── faults ──────────────────────────────────────────────────────────────────

/// Per-node link behaviour. Rates are parts per mille, drawn from the link
/// PRNG once per frame in each direction.
pub const LinkFaults = struct {
    /// Fixed one-way delay applied to every frame in each direction.
    delay_ms: Time = 0,
    /// Uniform extra delay in `[0, jitter_ms]`.
    jitter_ms: Time = 0,
    loss_permille: u16 = 0,
    dup_permille: u16 = 0,
    /// A reordered frame is simply delayed by `reorder_extra_ms`, which is what
    /// reordering *is* on a single link: it arrives after something newer.
    reorder_permille: u16 = 0,
    reorder_extra_ms: Time = 50,
};

/// A scheduled, protocol-level or link-level perturbation of one node.
pub const FaultKind = union(enum) {
    /// Stop answering entirely until `until_ms` (use `std.math.maxInt(u64)` for
    /// "never comes back"). The device is powered but mute — the failure mode a
    /// master's timeout logic exists for.
    silent: struct { until_ms: Time },
    /// Answer, but `extra_ms` late, until `until_ms`.
    slow: struct { extra_ms: Time, until_ms: Time },
    /// Report a device problem in whatever way the protocol has: a Modbus
    /// `SlaveDeviceFailure` exception, DNP3 IIN1.6, an S7 CPU in STOP, IEC 104
    /// `iv` quality.
    trouble: struct { on: bool },
    /// Power-cycle the responder: state returns to as-constructed, so the
    /// master sees the restart indication.
    restart,
    /// Clear every active behaviour fault on the node (not the link rates).
    heal,
    /// Replace the node's link fault rates wholesale.
    link: LinkFaults,
    /// Drop the next `count` inbound frames.
    drop_next: struct { count: u32 },
    /// Duplicate the next `count` inbound frames.
    dup_next: struct { count: u32 },
    /// Delay the next `count` inbound frames by `extra_ms`.
    delay_next: struct { count: u32, extra_ms: Time },
};

pub const Fault = struct {
    at_ms: Time,
    node: NodeId,
    kind: FaultKind,
};

// ── the trace ───────────────────────────────────────────────────────────────

pub const TraceKind = enum {
    /// A frame was handed to the node's responder.
    delivered,
    /// The node answered; the bytes are on their way out.
    replied,
    /// A tick produced unsolicited traffic.
    tick_replied,
    /// A frame reached `outbound()`.
    emitted,
    /// Link loss ate an inbound frame.
    dropped_in,
    /// Link loss ate an outbound frame.
    dropped_out,
    duplicated_in,
    duplicated_out,
    delayed_in,
    /// The node was silent (or slow past its window) and said nothing.
    silent,
    /// The responder returned an error.
    responder_error,
    /// A reply did not fit the fleet's per-frame buffer.
    output_overflow,
    /// The in-flight slot pool or the outbox was full.
    capacity_exhausted,
    /// A responder emitted bytes that do not parse as its own framing.
    bad_framing,
    control_applied,
    control_unsupported,
    signal_fired,
};

pub const TraceEntry = struct {
    time: Time,
    node: NodeId,
    kind: TraceKind,
    /// Offset/length into `traceBytes()`. Zero-length for non-frame entries.
    off: u32 = 0,
    len: u32 = 0,
};

/// A frame the fleet wants transmitted on a node's behalf.
pub const OutFrame = struct {
    node: NodeId,
    time: Time,
    off: u32,
    len: u32,
};

// ── per-node bookkeeping ────────────────────────────────────────────────────

pub const NodeStats = struct {
    delivered: u64 = 0,
    replied: u64 = 0,
    emitted: u64 = 0,
    ticks: u64 = 0,
    dropped_in: u64 = 0,
    dropped_out: u64 = 0,
    duplicated: u64 = 0,
    silent_drops: u64 = 0,
    responder_errors: u64 = 0,
    restarts: u64 = 0,
};

pub const NodeSpec = struct {
    node: Node,
    /// Fire `tick` this often. Zero means "only when `nextDeadline` asks".
    tick_period_ms: Time = 0,
    link: LinkFaults = .{},
    /// Opaque caller tag (a device id, an index into the caller's own table).
    tag: u64 = 0,
};

const Entry = struct {
    node: Node,
    tick_period_ms: Time,
    link: LinkFaults,
    tag: u64,
    stats: NodeStats = .{},
    silent_until: Time = 0,
    slow_until: Time = 0,
    slow_extra: Time = 0,
    trouble: bool = false,
    drop_next: u32 = 0,
    dup_next: u32 = 0,
    delay_next: u32 = 0,
    delay_next_extra: Time = 0,
    tick_pending: bool = false,
};

// ── the event queue ─────────────────────────────────────────────────────────

const EventKind = union(enum) {
    deliver: struct { node: NodeId, slot: u32 },
    emit: struct { node: NodeId, slot: u32 },
    tick: struct { node: NodeId },
    signal: struct { index: u32 },
    fault: struct { index: u32 },
};

const Event = struct {
    time: Time,
    seq: u64,
    kind: EventKind,

    /// The total order that makes the whole thing deterministic: time first,
    /// insertion sequence as the tie-break. No two events compare equal.
    fn before(a: Event, b: Event) bool {
        if (a.time != b.time) return a.time < b.time;
        return a.seq < b.seq;
    }
};

// ── options + errors ────────────────────────────────────────────────────────

pub const Options = struct {
    seed: u64 = 0,
    /// Largest single frame the fleet carries. A reply bigger than this is a
    /// logged `output_overflow`, never a stomp.
    max_frame_len: usize = 1024,
    /// How many frames may be queued (in flight) at once, fleet-wide.
    inflight_capacity: usize = 512,
    /// Trace ring size in entries. The ring may wrap; the fingerprint does not.
    trace_capacity: usize = 4096,
    /// Byte budget for trace frame payloads.
    trace_bytes: usize = 128 * 1024,
    /// Byte budget for one `advance`'s worth of outbound frames.
    outbox_bytes: usize = 128 * 1024,
    /// Record frame payloads in the trace. Off for scale runs, where only the
    /// fingerprint and the counters matter.
    record_frames: bool = true,
};

pub const Error = error{
    /// `submit` named a node that does not exist.
    UnknownNode,
    /// The frame is larger than `max_frame_len`.
    FrameTooLarge,
    /// No free in-flight slot. The fleet stays consistent; the frame is lost
    /// and counted (`capacity_exhausted` in the trace).
    QueueFull,
} || Allocator.Error;

// ── the fleet ───────────────────────────────────────────────────────────────

pub const Fleet = struct {
    gpa: Allocator,
    opts: Options,

    nodes: std.ArrayList(Entry) = .empty,
    signals: std.ArrayList(*Signal) = .empty,
    faults: std.ArrayList(Fault) = .empty,
    partitions: std.ArrayList(Partition) = .empty,

    heap: std.ArrayList(Event) = .empty,
    seq: u64 = 0,

    // Fixed slot pool for in-flight frame bytes.
    slot_bytes: []u8 = &.{},
    slot_len: []u32 = &.{},
    slot_delayed: []bool = &.{},
    free_slots: []u32 = &.{},
    free_count: usize = 0,

    // The trace ring.
    trace_ring: []TraceEntry = &.{},
    trace_head: usize = 0,
    trace_count: usize = 0,
    trace_total: u64 = 0,
    trace_buf: []u8 = &.{},
    trace_used: usize = 0,
    fingerprint: u64 = 0xcbf29ce484222325,

    // This advance's outbound frames.
    out_frames: std.ArrayList(OutFrame) = .empty,
    out_buf: []u8 = &.{},
    out_used: usize = 0,

    scratch: []u8 = &.{},

    // Who asked (internal, used by the socket bindings in `tcp.zig`). A frame
    // submitted while `origin` is non-zero keeps that value through delivery,
    // faults and delay: `out_origin[i]` is the origin of `outbound()[i]`.
    // Zero is nobody: a direct `submit`, or a frame a `tick` produced.
    origin: u64 = 0,
    /// The last origin number a binding took.
    origin_seq: u64 = 0,
    slot_origin: []u64 = &.{},
    out_origin: std.ArrayList(u64) = .empty,

    link_prng: std.Random.DefaultPrng,
    signal_prng: std.Random.DefaultPrng,

    now: Time = 0,
    /// Events processed over the fleet's whole life.
    events_processed: u64 = 0,
    /// Frames lost because a pool or budget was exhausted.
    capacity_losses: u64 = 0,

    /// Test-only one-shot hook: the next `freeSlot` silently drops the slot
    /// instead of returning it, then clears itself. Lets `Vopr`'s `SlotLeak`
    /// invariant be exercised by a real (if synthetic) defect instead of only
    /// existing as a measurement recorded in `SPEC.md` — see `vopr.zig`'s
    /// `leak_slot` option. Never set outside a test.
    leak_slot_once: bool = false,

    const Partition = struct { id: u32, cut: []const NodeId };

    /// Separate stream constant so the signal PRNG cannot alias the link one.
    const signal_salt: u64 = 0x9E37_79B9_7F4A_7C15;

    pub fn init(gpa: Allocator, opts: Options) Allocator.Error!Fleet {
        var f = Fleet{
            .gpa = gpa,
            .opts = opts,
            .link_prng = std.Random.DefaultPrng.init(opts.seed),
            .signal_prng = std.Random.DefaultPrng.init(opts.seed ^ signal_salt),
        };
        errdefer f.deinit();
        // Slot numbers are `u32` and the pool is one block: refuse what neither holds.
        if (opts.inflight_capacity > std.math.maxInt(u32)) return error.OutOfMemory;
        const pool = std.math.mul(usize, opts.inflight_capacity, opts.max_frame_len) catch return error.OutOfMemory;
        f.slot_bytes = try gpa.alloc(u8, pool);
        f.slot_len = try gpa.alloc(u32, opts.inflight_capacity);
        f.slot_delayed = try gpa.alloc(bool, opts.inflight_capacity);
        f.free_slots = try gpa.alloc(u32, opts.inflight_capacity);
        for (f.free_slots, 0..) |*s, i| s.* = @intCast(i);
        f.free_count = opts.inflight_capacity;
        f.trace_ring = try gpa.alloc(TraceEntry, opts.trace_capacity);
        f.trace_buf = try gpa.alloc(u8, opts.trace_bytes);
        f.out_buf = try gpa.alloc(u8, opts.outbox_bytes);
        f.scratch = try gpa.alloc(u8, opts.max_frame_len);
        f.slot_origin = try gpa.alloc(u64, opts.inflight_capacity);
        return f;
    }

    pub fn deinit(self: *Fleet) void {
        self.nodes.deinit(self.gpa);
        self.signals.deinit(self.gpa);
        self.faults.deinit(self.gpa);
        self.partitions.deinit(self.gpa);
        self.heap.deinit(self.gpa);
        self.out_frames.deinit(self.gpa);
        self.out_origin.deinit(self.gpa);
        if (self.slot_origin.len != 0) self.gpa.free(self.slot_origin);
        if (self.slot_bytes.len != 0) self.gpa.free(self.slot_bytes);
        if (self.slot_len.len != 0) self.gpa.free(self.slot_len);
        if (self.slot_delayed.len != 0) self.gpa.free(self.slot_delayed);
        if (self.free_slots.len != 0) self.gpa.free(self.free_slots);
        if (self.trace_ring.len != 0) self.gpa.free(self.trace_ring);
        if (self.trace_buf.len != 0) self.gpa.free(self.trace_buf);
        if (self.out_buf.len != 0) self.gpa.free(self.out_buf);
        if (self.scratch.len != 0) self.gpa.free(self.scratch);
        self.* = undefined;
    }

    // ── building the fleet ──────────────────────────────────────────────────

    pub fn addNode(self: *Fleet, spec: NodeSpec) Allocator.Error!NodeId {
        const id: NodeId = @intCast(self.nodes.items.len);
        try self.nodes.append(self.gpa, .{
            .node = spec.node,
            .tick_period_ms = spec.tick_period_ms,
            .link = spec.link,
            .tag = spec.tag,
        });
        if (spec.tick_period_ms != 0 and spec.node.hasTick()) {
            self.nodes.items[id].tick_pending = true;
            try self.push(self.now +| spec.tick_period_ms, .{ .tick = .{ .node = id } });
        }
        return id;
    }

    /// Register a caller-owned signal. It fires at `start_ms`, then every
    /// `period_ms`.
    pub fn addSignal(self: *Fleet, signal: *Signal) Allocator.Error!void {
        const index: u32 = @intCast(self.signals.items.len);
        try self.signals.append(self.gpa, signal);
        try self.push(@max(signal.start_ms, self.now), .{ .signal = .{ .index = index } });
    }

    pub fn addFault(self: *Fleet, fault: Fault) Allocator.Error!void {
        const index: u32 = @intCast(self.faults.items.len);
        try self.faults.append(self.gpa, fault);
        try self.push(@max(fault.at_ms, self.now), .{ .fault = .{ .index = index } });
    }

    /// Translate a `netsim` fault trace into fleet faults. This is the reuse
    /// seam: netsim already owns the seeded churn-and-recover schedule fuzzer,
    /// the replayable trace format and the delta-debugging shrinker, so the
    /// fleet borrows the schedule rather than growing a second one.
    ///
    /// A fleet is a star (every device talks to the outside world, not to its
    /// peers), so the link-scoped kinds are mapped onto the device end of the
    /// link and `clock_jump` has no fleet meaning — the count of unmapped
    /// events is returned so a caller can see what was dropped.
    pub fn applyNetsimTrace(self: *Fleet, events: []const netsim.FaultEvent) Allocator.Error!usize {
        var unmapped: usize = 0;
        for (events) |e| {
            const t: Time = e.time;
            switch (e.kind) {
                .crash_node => |c| try self.addFault(.{ .at_ms = t, .node = idOf(c.node), .kind = .{ .silent = .{ .until_ms = std.math.maxInt(Time) } } }),
                .restart_node => |c| {
                    try self.addFault(.{ .at_ms = t, .node = idOf(c.node), .kind = .heal });
                    try self.addFault(.{ .at_ms = t, .node = idOf(c.node), .kind = .restart });
                },
                .drop_once => |l| try self.addFault(.{ .at_ms = t, .node = idOf(l.b), .kind = .{ .drop_next = .{ .count = 1 } } }),
                .dup_once => |l| try self.addFault(.{ .at_ms = t, .node = idOf(l.b), .kind = .{ .dup_next = .{ .count = 1 } } }),
                .delay_once => |l| try self.addFault(.{ .at_ms = t, .node = idOf(l.b), .kind = .{ .delay_next = .{ .count = 1, .extra_ms = l.extra } } }),
                .link_down => |l| try self.addFault(.{ .at_ms = t, .node = idOf(l.b), .kind = .{ .silent = .{ .until_ms = std.math.maxInt(Time) } } }),
                .link_up => |l| try self.addFault(.{ .at_ms = t, .node = idOf(l.b), .kind = .heal }),
                .partition => |p| {
                    try self.partitions.append(self.gpa, .{ .id = p.id, .cut = p.cut });
                    for (p.cut) |n| try self.addFault(.{ .at_ms = t, .node = idOf(n), .kind = .{ .silent = .{ .until_ms = std.math.maxInt(Time) } } });
                },
                .heal => |h| {
                    for (self.partitions.items) |p| {
                        if (p.id != h.id) continue;
                        for (p.cut) |n| try self.addFault(.{ .at_ms = t, .node = idOf(n), .kind = .heal });
                    }
                },
                .clock_jump => unmapped += 1,
            }
        }
        return unmapped;
    }

    fn idOf(n: netsim.NodeId) NodeId {
        return @intCast(n);
    }

    // ── driving it ──────────────────────────────────────────────────────────

    /// Hand one complete inbound frame to a node. `at_ms` must not be in the
    /// past. Link faults (loss / duplication / delay / reorder) are drawn here,
    /// in submission order, which is what makes them replayable.
    pub fn submit(self: *Fleet, node: NodeId, frame: []const u8, at_ms: Time) Error!void {
        if (node >= self.nodes.items.len) return error.UnknownNode;
        if (frame.len > self.opts.max_frame_len) return error.FrameTooLarge;
        const e = &self.nodes.items[node];
        const at = @max(at_ms, self.now);

        if (e.drop_next > 0) {
            e.drop_next -= 1;
            e.stats.dropped_in += 1;
            self.record(at, node, .dropped_in, frame);
            return;
        }
        const rand = self.link_prng.random();
        if (permille(rand, e.link.loss_permille)) {
            e.stats.dropped_in += 1;
            self.record(at, node, .dropped_in, frame);
            return;
        }

        var delay = e.link.delay_ms +| jitter(rand, e.link.jitter_ms);
        if (e.delay_next > 0) {
            e.delay_next -= 1;
            delay +|= e.delay_next_extra;
            self.record(at, node, .delayed_in, frame);
        } else if (permille(rand, e.link.reorder_permille)) {
            delay +|= e.link.reorder_extra_ms;
            self.record(at, node, .delayed_in, frame);
        }

        var copies: usize = 1;
        if (e.dup_next > 0) {
            e.dup_next -= 1;
            copies = 2;
            self.record(at, node, .duplicated_in, frame);
        } else if (permille(rand, e.link.dup_permille)) {
            copies = 2;
            e.stats.duplicated += 1;
            self.record(at, node, .duplicated_in, frame);
        }

        for (0..copies) |_| {
            const slot = self.takeSlot(frame) orelse {
                self.noteCapacity(at, node);
                return;
            };
            self.slot_origin[slot] = self.origin;
            try self.push(at +| delay, .{ .deliver = .{ .node = node, .slot = slot } });
        }
    }

    /// Split `bytes` into frames using the node's framing and submit each. The
    /// return value is how many bytes were consumed — a partial tail is left
    /// for the caller to re-present with more data.
    pub fn submitStream(self: *Fleet, node: NodeId, bytes: []const u8, at_ms: Time) Error!usize {
        if (node >= self.nodes.items.len) return error.UnknownNode;
        const framing = self.nodes.items[node].node.framing;
        var it = node_mod.FrameIterator.init(framing, bytes);
        while (it.next()) |frame| try self.submit(node, frame, at_ms);
        if (it.bad) {
            // Unparseable head: hand what is left to the responder anyway
            // and let it produce whatever a real device would (usually
            // silence). Dropping it here would hide the hostile case. Not the
            // frames before it: those are submitted already.
            try self.submit(node, it.rest(), at_ms);
            return bytes.len;
        }
        return bytes.len - it.rest().len;
    }

    /// Run every event due at or before `to_ms`. Returns how many fired.
    /// Frames the fleet wants transmitted are in `outbound()` afterwards; they
    /// stay valid until the next `advance`.
    ///
    /// Costs one step per due event: a short period and a distant `to_ms` take that
    /// long.
    pub fn advance(self: *Fleet, to_ms: Time) Error!usize {
        self.out_frames.clearRetainingCapacity();
        self.out_origin.clearRetainingCapacity();
        self.out_used = 0;
        var fired: usize = 0;
        while (self.heap.items.len != 0 and self.heap.items[0].time <= to_ms) {
            const ev = self.pop().?;
            self.now = ev.time;
            fired += 1;
            self.events_processed += 1;
            try self.run(ev);
        }
        self.now = @max(self.now, to_ms);
        return fired;
    }

    /// Simulated time of the next pending event, if any.
    pub fn nextEventTime(self: *const Fleet) ?Time {
        if (self.heap.items.len == 0) return null;
        return self.heap.items[0].time;
    }

    pub fn outbound(self: *const Fleet) []const OutFrame {
        return self.out_frames.items;
    }

    pub fn frameBytes(self: *const Fleet, f: OutFrame) []const u8 {
        if (f.off > self.out_buf.len or f.len > self.out_buf.len - f.off) return &.{};
        return self.out_buf[f.off..][0..f.len];
    }

    /// All zeros for a node that does not exist.
    pub fn stats(self: *const Fleet, node: NodeId) NodeStats {
        if (node >= self.nodes.items.len) return .{};
        return self.nodes.items[node].stats;
    }

    pub fn nodeCount(self: *const Fleet) usize {
        return self.nodes.items.len;
    }

    /// Zero for a node that does not exist.
    pub fn tagOf(self: *const Fleet, node: NodeId) u64 {
        if (node >= self.nodes.items.len) return 0;
        return self.nodes.items[node].tag;
    }

    /// `.custom` for a node that does not exist.
    pub fn protocolOf(self: *const Fleet, node: NodeId) Protocol {
        if (node >= self.nodes.items.len) return .custom;
        return self.nodes.items[node].node.protocol;
    }

    // ── event handling ──────────────────────────────────────────────────────

    fn run(self: *Fleet, ev: Event) Error!void {
        switch (ev.kind) {
            .deliver => |d| try self.onDeliver(ev.time, d.node, d.slot),
            .emit => |d| self.onEmit(ev.time, d.node, d.slot),
            .tick => |d| try self.onTick(ev.time, d.node),
            .signal => |d| try self.onSignal(ev.time, d.index),
            .fault => |d| self.onFault(ev.time, d.index),
        }
    }

    fn onDeliver(self: *Fleet, t: Time, node: NodeId, slot: u32) Error!void {
        const e = &self.nodes.items[node];
        const frame = self.slotBytes(slot);

        if (t < e.silent_until) {
            e.stats.silent_drops += 1;
            self.record(t, node, .silent, frame);
            self.freeSlot(slot);
            return;
        }
        if (t < e.slow_until and !self.slot_delayed[slot]) {
            self.slot_delayed[slot] = true;
            self.record(t, node, .delayed_in, frame);
            try self.push(t +| e.slow_extra, .{ .deliver = .{ .node = node, .slot = slot } });
            return;
        }

        e.stats.delivered += 1;
        self.record(t, node, .delivered, frame);

        const origin = self.slot_origin[slot]; // before `sendOut` can reuse the slot
        const reply = e.node.deliver(frame, self.scratch, t) catch |err| {
            e.stats.responder_errors += 1;
            self.record(t, node, switch (err) {
                error.OutputTooSmall => .output_overflow,
                error.ResponderFailed => .responder_error,
            }, &.{});
            self.freeSlot(slot);
            try self.rescheduleTick(node, t);
            return;
        };
        self.freeSlot(slot);
        if (reply) |bytes| {
            e.stats.replied += 1;
            self.record(t, node, .replied, bytes);
            try self.sendOut(t, node, bytes, origin);
        }
        try self.rescheduleTick(node, t);
    }

    fn onTick(self: *Fleet, t: Time, node: NodeId) Error!void {
        const e = &self.nodes.items[node];
        e.tick_pending = false;
        e.stats.ticks += 1;

        if (t >= e.silent_until) {
            const reply = e.node.tick(self.scratch, t) catch |err| {
                e.stats.responder_errors += 1;
                self.record(t, node, switch (err) {
                    error.OutputTooSmall => .output_overflow,
                    error.ResponderFailed => .responder_error,
                }, &.{});
                try self.rescheduleTick(node, t);
                return;
            };
            if (reply) |bytes| {
                e.stats.replied += 1;
                self.record(t, node, .tick_replied, bytes);
                try self.sendOut(t, node, bytes, 0);
            }
        }
        try self.rescheduleTick(node, t);
    }

    /// One outstanding tick per node, at the earliest of the periodic slot and
    /// whatever `nextDeadline` asks for. That bound is what keeps 1000 nodes
    /// from turning into 1000 timers per millisecond.
    fn rescheduleTick(self: *Fleet, node: NodeId, t: Time) Error!void {
        const e = &self.nodes.items[node];
        if (e.tick_pending or !e.node.hasTick()) return;
        var when: ?Time = null;
        if (e.tick_period_ms != 0) when = t +| e.tick_period_ms;
        if (e.node.nextDeadline(t)) |d| {
            const clamped = @max(d, t +| 1); // never schedule in the past
            when = if (when) |w| @min(w, clamped) else clamped;
        }
        const at = when orelse return;
        if (at <= t) return; // the end of time: again at `t` would never stop
        e.tick_pending = true;
        try self.push(at, .{ .tick = .{ .node = node } });
    }

    fn onSignal(self: *Fleet, t: Time, index: u32) Error!void {
        const sig = self.signals.items[index];
        sig.fire(t, self.signal_prng.random());
        self.record(t, 0, .signal_fired, &.{});
        if (sig.period_ms != 0 and t < std.math.maxInt(Time)) {
            try self.push(t +| sig.period_ms, .{ .signal = .{ .index = index } });
        }
    }

    fn onFault(self: *Fleet, t: Time, index: u32) void {
        const f = self.faults.items[index];
        if (f.node >= self.nodes.items.len) return;
        const e = &self.nodes.items[f.node];
        switch (f.kind) {
            .silent => |s| e.silent_until = s.until_ms,
            .slow => |s| {
                e.slow_until = s.until_ms;
                e.slow_extra = s.extra_ms;
            },
            .trouble => |s| {
                e.trouble = s.on;
                const op: Control = if (s.on) .trouble_on else .trouble_off;
                const ok = e.node.control(op, t);
                self.record(t, f.node, if (ok) .control_applied else .control_unsupported, &.{});
            },
            .restart => {
                const ok = e.node.control(.restart, t);
                e.stats.restarts += 1;
                self.record(t, f.node, if (ok) .control_applied else .control_unsupported, &.{});
            },
            .heal => {
                e.silent_until = 0;
                e.slow_until = 0;
                e.slow_extra = 0;
                e.drop_next = 0;
                e.dup_next = 0;
                e.delay_next = 0;
                if (e.trouble) {
                    e.trouble = false;
                    _ = e.node.control(.trouble_off, t);
                }
                self.record(t, f.node, .control_applied, &.{});
            },
            .link => |l| e.link = l,
            .drop_next => |s| e.drop_next +|= s.count,
            .dup_next => |s| e.dup_next +|= s.count,
            .delay_next => |s| {
                e.delay_next +|= s.count;
                e.delay_next_extra = s.extra_ms;
            },
        }
    }

    /// Cut a responder's output back into wire frames, apply the outbound link
    /// faults per frame, and schedule each one's arrival at the far end.
    fn sendOut(self: *Fleet, t: Time, node: NodeId, bytes: []const u8, origin: u64) Error!void {
        const e = &self.nodes.items[node];
        const framing = e.node.framing;
        var it = node_mod.FrameIterator.init(framing, bytes);
        while (it.next()) |frame| try self.sendFrame(t, node, frame, origin);
        // Whatever the framing could not parse is the unconsumed remainder: the
        // whole reply when nothing parsed, the tail after the frames already
        // sent otherwise. Ship it rather than swallow it (a fleet that hides a
        // responder bug is worse than useless), but never re-send frames that
        // already went out.
        if (it.rest().len != 0) {
            self.record(t, node, .bad_framing, it.rest());
            try self.sendFrame(t, node, it.rest(), origin);
        }
    }

    fn sendFrame(self: *Fleet, t: Time, node: NodeId, frame: []const u8, origin: u64) Error!void {
        const e = &self.nodes.items[node];
        const rand = self.link_prng.random();
        if (permille(rand, e.link.loss_permille)) {
            e.stats.dropped_out += 1;
            self.record(t, node, .dropped_out, frame);
            return;
        }
        var delay = e.link.delay_ms +| jitter(rand, e.link.jitter_ms);
        if (permille(rand, e.link.reorder_permille)) delay +|= e.link.reorder_extra_ms;
        var copies: usize = 1;
        if (permille(rand, e.link.dup_permille)) {
            copies = 2;
            e.stats.duplicated += 1;
            self.record(t, node, .duplicated_out, frame);
        }
        for (0..copies) |_| {
            const slot = self.takeSlot(frame) orelse {
                self.noteCapacity(t, node);
                return;
            };
            self.slot_origin[slot] = origin;
            try self.push(t +| delay, .{ .emit = .{ .node = node, .slot = slot } });
        }
    }

    fn onEmit(self: *Fleet, t: Time, node: NodeId, slot: u32) void {
        const bytes = self.slotBytes(slot);
        const e = &self.nodes.items[node];
        if (self.out_used + bytes.len > self.out_buf.len) {
            self.noteCapacity(t, node);
            self.freeSlot(slot);
            return;
        }
        const off: u32 = @intCast(self.out_used);
        @memcpy(self.out_buf[self.out_used..][0..bytes.len], bytes);
        self.out_used += bytes.len;
        self.out_origin.ensureUnusedCapacity(self.gpa, 1) catch {
            self.noteCapacity(t, node);
            self.freeSlot(slot);
            return;
        };
        self.out_frames.append(self.gpa, .{
            .node = node,
            .time = t,
            .off = off,
            .len = @intCast(bytes.len),
        }) catch {
            self.out_used = off;
            self.noteCapacity(t, node);
            self.freeSlot(slot);
            return;
        };
        self.out_origin.appendAssumeCapacity(self.slot_origin[slot]);
        e.stats.emitted += 1;
        self.record(t, node, .emitted, bytes);
        self.freeSlot(slot);
    }

    fn noteCapacity(self: *Fleet, t: Time, node: NodeId) void {
        self.capacity_losses += 1;
        self.record(t, node, .capacity_exhausted, &.{});
    }

    // ── slot pool ───────────────────────────────────────────────────────────

    fn takeSlot(self: *Fleet, bytes: []const u8) ?u32 {
        if (bytes.len > self.opts.max_frame_len) return null;
        if (self.free_count == 0) return null;
        self.free_count -= 1;
        const slot = self.free_slots[self.free_count];
        const base = @as(usize, slot) * self.opts.max_frame_len;
        @memcpy(self.slot_bytes[base..][0..bytes.len], bytes);
        self.slot_len[slot] = @intCast(bytes.len);
        self.slot_delayed[slot] = false;
        return slot;
    }

    fn slotBytes(self: *const Fleet, slot: u32) []const u8 {
        const base = @as(usize, slot) * self.opts.max_frame_len;
        return self.slot_bytes[base..][0..self.slot_len[slot]];
    }

    fn freeSlot(self: *Fleet, slot: u32) void {
        if (self.leak_slot_once) {
            self.leak_slot_once = false;
            return; // deliberately dropped once, see `leak_slot_once`'s doc
        }
        self.free_slots[self.free_count] = slot;
        self.free_count += 1;
    }

    // ── the heap ────────────────────────────────────────────────────────────

    fn push(self: *Fleet, at: Time, kind: EventKind) Allocator.Error!void {
        const ev = Event{ .time = at, .seq = self.seq, .kind = kind };
        self.seq += 1;
        try self.heap.append(self.gpa, ev);
        var i = self.heap.items.len - 1;
        while (i > 0) {
            const parent = (i - 1) / 2;
            if (!Event.before(self.heap.items[i], self.heap.items[parent])) break;
            std.mem.swap(Event, &self.heap.items[i], &self.heap.items[parent]);
            i = parent;
        }
    }

    fn pop(self: *Fleet) ?Event {
        if (self.heap.items.len == 0) return null;
        const top = self.heap.items[0];
        const last = self.heap.pop().?;
        if (self.heap.items.len == 0) return top;
        self.heap.items[0] = last;
        var i: usize = 0;
        while (true) {
            const l = 2 * i + 1;
            const r = l + 1;
            var best = i;
            if (l < self.heap.items.len and Event.before(self.heap.items[l], self.heap.items[best])) best = l;
            if (r < self.heap.items.len and Event.before(self.heap.items[r], self.heap.items[best])) best = r;
            if (best == i) break;
            std.mem.swap(Event, &self.heap.items[i], &self.heap.items[best]);
            i = best;
        }
        return top;
    }

    // ── the trace ───────────────────────────────────────────────────────────

    fn record(self: *Fleet, t: Time, node: NodeId, kind: TraceKind, bytes: []const u8) void {
        // The fingerprint covers every entry ever produced, including the
        // payload, whether or not the ring kept it. That is what makes "same
        // seed, same trace" checkable on a 1000-node run whose full trace would
        // never fit in memory.
        self.mix(t);
        self.mix(node);
        self.mix(@backingInt(kind));
        self.mix(bytes.len);
        for (bytes) |b| self.mix(b);

        if (self.trace_ring.len == 0) return;
        var off: u32 = 0;
        var len: u32 = 0;
        if (self.opts.record_frames and bytes.len != 0 and
            self.trace_used + bytes.len <= self.trace_buf.len)
        {
            off = @intCast(self.trace_used);
            len = @intCast(bytes.len);
            @memcpy(self.trace_buf[self.trace_used..][0..bytes.len], bytes);
            self.trace_used += bytes.len;
        }
        const idx = (self.trace_head + self.trace_count) % self.trace_ring.len;
        if (self.trace_count == self.trace_ring.len) {
            self.trace_head = (self.trace_head + 1) % self.trace_ring.len;
        } else {
            self.trace_count += 1;
        }
        self.trace_ring[idx] = .{ .time = t, .node = node, .kind = kind, .off = off, .len = len };
        self.trace_total += 1;
    }

    fn mix(self: *Fleet, v: anytype) void {
        var x: u64 = @intCast(v);
        var i: usize = 0;
        while (i < 8) : (i += 1) {
            self.fingerprint ^= x & 0xFF;
            self.fingerprint *%= 0x100000001b3;
            x >>= 8;
        }
    }

    /// Trace entries still in the ring, oldest first. `out` must hold
    /// `traceLen()` entries.
    pub fn traceInto(self: *const Fleet, out: []TraceEntry) []TraceEntry {
        const n = @min(out.len, self.trace_count);
        for (0..n) |i| out[i] = self.trace_ring[(self.trace_head + i) % self.trace_ring.len];
        return out[0..n];
    }

    pub fn traceLen(self: *const Fleet) usize {
        return self.trace_count;
    }

    pub fn traceBytes(self: *const Fleet, e: TraceEntry) []const u8 {
        if (e.off > self.trace_buf.len or e.len > self.trace_buf.len - e.off) return &.{};
        return self.trace_buf[e.off..][0..e.len];
    }
};

// ── PRNG helpers (the ONLY randomness in the module) ────────────────────────

fn permille(rand: std.Random, rate: u16) bool {
    if (rate == 0) return false;
    if (rate >= 1000) return true;
    return rand.uintLessThan(u16, 1000) < rate;
}

fn jitter(rand: std.Random, span: Time) Time {
    if (span == 0) return 0;
    return rand.uintAtMost(u64, span);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// A minimal echo responder with a 4-byte length-prefixed framing of its own,
/// so the scheduler can be tested without dragging a real protocol in.
const Echo = struct {
    replies: usize = 0,
    ticks: usize = 0,
    tick_payload: ?[]const u8 = null,
    fail: bool = false,
    restarts: usize = 0,
    trouble: bool = false,
    trouble_offs: usize = 0,

    fn node(self: *Echo) Node {
        return .{
            .ctx = self,
            .protocol = .custom,
            .framing = .opaque_whole,
            .vtable = &.{
                .deliver = deliverFn,
                .tick = tickFn,
                .control = controlFn,
            },
        };
    }

    fn deliverFn(ctx: *anyopaque, bytes: []const u8, out: []u8, now_ms: Time) node_mod.NodeError!?[]const u8 {
        _ = now_ms;
        const self: *Echo = @ptrCast(@alignCast(ctx));
        if (self.fail) return error.ResponderFailed;
        if (bytes.len > out.len) return error.OutputTooSmall;
        @memcpy(out[0..bytes.len], bytes);
        self.replies += 1;
        return out[0..bytes.len];
    }

    fn tickFn(ctx: *anyopaque, out: []u8, now_ms: Time) node_mod.NodeError!?[]const u8 {
        _ = now_ms;
        const self: *Echo = @ptrCast(@alignCast(ctx));
        self.ticks += 1;
        const p = self.tick_payload orelse return null;
        if (p.len > out.len) return error.OutputTooSmall;
        @memcpy(out[0..p.len], p);
        return out[0..p.len];
    }

    fn controlFn(ctx: *anyopaque, op: node_mod.Control, now_ms: Time) bool {
        _ = now_ms;
        const self: *Echo = @ptrCast(@alignCast(ctx));
        switch (op) {
            .restart => self.restarts += 1,
            .trouble_on => self.trouble = true,
            .trouble_off => {
                self.trouble = false;
                self.trouble_offs += 1;
            },
        }
        return true;
    }
};

test "scheduler: a submitted frame comes back out after the link delay" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node(), .link = .{ .delay_ms = 10 } });

    try fleet.submit(id, "hello", 0);
    _ = try fleet.advance(5);
    try testing.expectEqual(@as(usize, 0), fleet.outbound().len); // still in flight

    _ = try fleet.advance(30);
    try testing.expectEqual(@as(usize, 1), fleet.outbound().len);
    const f = fleet.outbound()[0];
    try testing.expectEqualSlices(u8, "hello", fleet.frameBytes(f));
    try testing.expectEqual(@as(Time, 20), f.time); // 10 in + 10 out
}

test "scheduler: outbound is cleared per advance, not accumulated" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    try fleet.submit(id, "a", 0);
    _ = try fleet.advance(10);
    try testing.expectEqual(@as(usize, 1), fleet.outbound().len);
    _ = try fleet.advance(20);
    try testing.expectEqual(@as(usize, 0), fleet.outbound().len);
}

test "faults: silent, slow, restart and heal are all clock-driven" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });

    try fleet.addFault(.{ .at_ms = 100, .node = id, .kind = .{ .silent = .{ .until_ms = 200 } } });
    try fleet.addFault(.{ .at_ms = 300, .node = id, .kind = .{ .slow = .{ .extra_ms = 50, .until_ms = 400 } } });
    try fleet.addFault(.{ .at_ms = 500, .node = id, .kind = .restart });

    try fleet.submit(id, "a", 0);
    _ = try fleet.advance(50);
    try testing.expectEqual(@as(usize, 1), fleet.outbound().len);

    try fleet.submit(id, "b", 150); // inside the silent window
    _ = try fleet.advance(250);
    try testing.expectEqual(@as(usize, 0), fleet.outbound().len);
    try testing.expectEqual(@as(u64, 1), fleet.stats(id).silent_drops);

    try fleet.submit(id, "c", 310); // inside the slow window
    _ = try fleet.advance(340);
    try testing.expectEqual(@as(usize, 0), fleet.outbound().len); // still late
    _ = try fleet.advance(380);
    try testing.expectEqual(@as(usize, 1), fleet.outbound().len);

    _ = try fleet.advance(600);
    try testing.expectEqual(@as(usize, 1), echo.restarts);
}

test "faults: one-shot drop / dup / delay behave exactly once" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });

    try fleet.addFault(.{ .at_ms = 0, .node = id, .kind = .{ .drop_next = .{ .count = 1 } } });
    try fleet.addFault(.{ .at_ms = 0, .node = id, .kind = .{ .dup_next = .{ .count = 1 } } });
    _ = try fleet.advance(1);

    try fleet.submit(id, "x", 1); // dropped
    _ = try fleet.advance(10);
    try testing.expectEqual(@as(usize, 0), fleet.outbound().len);

    try fleet.submit(id, "y", 10); // duplicated
    _ = try fleet.advance(20);
    try testing.expectEqual(@as(usize, 2), fleet.outbound().len);

    try fleet.submit(id, "z", 20); // ordinary
    _ = try fleet.advance(30);
    try testing.expectEqual(@as(usize, 1), fleet.outbound().len);
}

test "faults: an explicit delay_next pre-empts the random reorder check, not both" {
    // `submit`'s inbound path checks delay_next first and only falls back to
    // the random reorder roll `else if` it did not fire — an explicit
    // scheduled delay is what "this frame is delayed" already means, so a
    // reorder roll on top would double-count the same event. Set
    // reorder_permille so high (1000 == always) that a version which checks
    // both independently (dropping the "else") stacks reorder_extra_ms on
    // top of delay_next's extra_ms; the exact `.delivered` timestamp is the
    // only way to tell the two apart, since either way *something* is
    // delayed.
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node(), .link = .{
        .reorder_permille = 1000,
        .reorder_extra_ms = 500,
    } });
    try fleet.addFault(.{ .at_ms = 0, .node = id, .kind = .{ .delay_next = .{ .count = 1, .extra_ms = 7 } } });
    _ = try fleet.advance(1);

    try fleet.submit(id, "x", 1);
    _ = try fleet.advance(8); // 1 (submit time) + 7 (delay_next only)

    var buf: [16]TraceEntry = undefined;
    const trace = fleet.traceInto(&buf);
    var delivered_at: ?Time = null;
    for (trace) |e| {
        if (e.kind == .delivered) delivered_at = e.time;
    }
    try testing.expectEqual(@as(?Time, 8), delivered_at);
}

test "faults: an explicit dup_next pre-empts the random dup roll, not both" {
    // Same shape as the delay_next case above, for the dup_next/dup_permille
    // pair. `link.dup_permille` governs BOTH directions independently (the
    // echoed reply gets its own roll going back out), and `stats.duplicated`
    // is shared by both, so neither is a clean signal here. `.duplicated_in`
    // trace entries are recorded only on the inbound path this check lives
    // in: exactly one submitted frame duplicated via `dup_next` alone must
    // produce exactly one such entry. A version that checks `dup_next` and
    // the guaranteed (permille = 1000) random roll independently (dropping
    // the "else") would record it twice — once per branch — even though the
    // frame is still only duplicated into 2 copies either way (`copies = 2`
    // is idempotent), which is why `.delivered`/`outbound()` counts alone
    // can't tell the two apart.
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node(), .link = .{ .dup_permille = 1000 } });
    try fleet.addFault(.{ .at_ms = 0, .node = id, .kind = .{ .dup_next = .{ .count = 1 } } });
    _ = try fleet.advance(1);

    try fleet.submit(id, "x", 1);
    _ = try fleet.advance(10);

    try testing.expectEqual(@as(u64, 2), fleet.stats(id).delivered); // really duplicated

    var buf: [16]TraceEntry = undefined;
    const trace = fleet.traceInto(&buf);
    var duplicated_in_count: usize = 0;
    for (trace) |e| {
        if (e.kind == .duplicated_in) duplicated_in_count += 1;
    }
    try testing.expectEqual(@as(usize, 1), duplicated_in_count);
}

test "faults: trouble is reported unsupported when the protocol has no word for it" {
    const Mute = struct {
        fn deliverFn(_: *anyopaque, _: []const u8, _: []u8, _: Time) node_mod.NodeError!?[]const u8 {
            return null;
        }
    };
    var dummy: u8 = 0;
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = .{
        .ctx = &dummy,
        .vtable = &.{ .deliver = Mute.deliverFn },
    } });
    try fleet.addFault(.{ .at_ms = 5, .node = id, .kind = .{ .trouble = .{ .on = true } } });
    _ = try fleet.advance(10);

    var buf: [16]TraceEntry = undefined;
    const trace = fleet.traceInto(&buf);
    var saw = false;
    for (trace) |e| {
        if (e.kind == .control_unsupported) saw = true;
    }
    try testing.expect(saw);
}

test "hostile: an unknown node and an over-long frame are typed errors" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{ .max_frame_len = 8 });
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    try testing.expectError(error.UnknownNode, fleet.submit(id + 1, "x", 0));
    try testing.expectError(error.UnknownNode, fleet.submit(99, "x", 0));
    try testing.expectError(error.FrameTooLarge, fleet.submit(id, "123456789", 0));
}

test "hostile: a responder that errors is counted, not propagated" {
    var echo = Echo{ .fail = true };
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    try fleet.submit(id, "x", 0);
    _ = try fleet.advance(10);
    try testing.expectEqual(@as(u64, 1), fleet.stats(id).responder_errors);
    try testing.expectEqual(@as(usize, 0), fleet.outbound().len);
}

test "hostile: a tick that overflows the frame buffer is logged, not a stomp" {
    const big = @as([64]u8, @splat(0xAA));
    var echo = Echo{ .tick_payload = &big };
    var fleet = try Fleet.init(testing.allocator, .{ .max_frame_len = 16 });
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node(), .tick_period_ms = 100 });
    _ = try fleet.advance(250);
    try testing.expect(fleet.stats(id).responder_errors >= 2);
    try testing.expectEqual(@as(usize, 0), fleet.outbound().len);

    var buf: [64]TraceEntry = undefined;
    var saw = false;
    for (fleet.traceInto(&buf)) |e| {
        if (e.kind == .output_overflow) saw = true;
    }
    try testing.expect(saw);
}

test "hostile: exhausting the in-flight pool loses frames but never corrupts" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{ .inflight_capacity = 4, .max_frame_len = 16 });
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node(), .link = .{ .delay_ms = 100 } });
    for (0..20) |i| try fleet.submit(id, "x", @intCast(i));
    try testing.expect(fleet.capacity_losses > 0);
    _ = try fleet.advance(1000);
    try testing.expectEqual(@as(usize, 4), fleet.outbound().len);
    // Every slot came back to the pool.
    try testing.expectEqual(@as(usize, 4), fleet.free_count);
}

test "determinism: same seed = identical fingerprint; different seed diverges" {
    const run = struct {
        fn go(seed: u64) !u64 {
            var echo = Echo{};
            var fleet = try Fleet.init(testing.allocator, .{
                .seed = seed,
                .max_frame_len = 32,
            });
            defer fleet.deinit();
            const id = try fleet.addNode(.{ .node = echo.node(), .link = .{
                .delay_ms = 5,
                .jitter_ms = 7,
                .loss_permille = 100,
                .dup_permille = 100,
                .reorder_permille = 100,
            } });
            var t: Time = 0;
            while (t < 2000) : (t += 10) {
                try fleet.submit(id, "poll", t);
                _ = try fleet.advance(t);
            }
            _ = try fleet.advance(5000);
            return fleet.fingerprint;
        }
    };
    const a = try run.go(1234);
    const b = try run.go(1234);
    const c = try run.go(4321);
    try testing.expectEqual(a, b);
    try testing.expect(a != c);
}

test "signals fire on their own schedule and land in every sink" {
    var reg: u16 = 0;
    var s_reg = drivers.ScaledRegister{ .cell = &reg };
    const sinks = [_]drivers.Sink{s_reg.sink()};
    var sig = Signal{
        .driver = .{ .ramp = .{ .start = 0, .per_ms = 1, .max = 1000 } },
        .sinks = &sinks,
        .period_ms = 100,
    };
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    try fleet.addSignal(&sig);
    _ = try fleet.advance(1000);
    try testing.expectEqual(@as(u64, 11), sig.fires); // t = 0,100,…,1000
    try testing.expectEqual(@as(u16, 1000), reg);
}

test "netsim trace maps onto fleet faults and reports what it cannot map" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    _ = try fleet.addNode(.{ .node = echo.node() });
    _ = try fleet.addNode(.{ .node = echo.node() });

    const events = [_]netsim.FaultEvent{
        .{ .time = 10, .kind = .{ .crash_node = .{ .node = 1 } } },
        .{ .time = 20, .kind = .{ .restart_node = .{ .node = 1 } } },
        .{ .time = 30, .kind = .{ .drop_once = .{ .a = 0, .b = 1 } } },
        .{ .time = 40, .kind = .{ .clock_jump = .{ .node = 0, .delta = 5 } } },
    };
    const unmapped = try fleet.applyNetsimTrace(&events);
    try testing.expectEqual(@as(usize, 1), unmapped); // clock_jump has no fleet meaning
    try testing.expectEqual(@as(usize, 4), fleet.faults.items.len);

    try fleet.submit(1, "a", 15);
    _ = try fleet.advance(18);
    try testing.expectEqual(@as(usize, 0), fleet.outbound().len); // crashed
    _ = try fleet.advance(25);
    try testing.expectEqual(@as(usize, 1), echo.restarts);
}

// ── whole-module mutation audit ──────────────────────────────────
//
// Each test below pins one behaviour the audit found unobserved: stats
// counters, boundary lengths, the one-outstanding-tick rule, heal clearing
// every field, trace ring wrap, PRNG draw counts and slot-flag reuse.

fn deliveredTimes(f: *const Fleet, out: []Time) []Time {
    var buf: [64]TraceEntry = undefined;
    var n: usize = 0;
    for (f.traceInto(&buf)) |e| {
        if (e.kind == .delivered and n < out.len) {
            out[n] = e.time;
            n += 1;
        }
    }
    return out[0..n];
}

fn countKind(f: *const Fleet, kind: TraceKind) usize {
    var buf: [256]TraceEntry = undefined;
    var n: usize = 0;
    for (f.traceInto(&buf)) |e| {
        if (e.kind == kind) n += 1;
    }
    return n;
}

test "addNode: a tick is scheduled only for a node that has one AND a period" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    try testing.expectEqual(@as(?Time, null), fleet.nextEventTime());
    _ = try fleet.addNode(.{ .node = echo.node(), .tick_period_ms = 0 }); // tick-capable, no period
    try testing.expectEqual(@as(?Time, null), fleet.nextEventTime());

    const Mute = struct {
        fn deliverFn(_: *anyopaque, _: []const u8, _: []u8, _: Time) node_mod.NodeError!?[]const u8 {
            return null;
        }
    };
    var dummy: u8 = 0;
    const mute = try fleet.addNode(.{ .node = .{ .ctx = &dummy, .vtable = &.{ .deliver = Mute.deliverFn } }, .tick_period_ms = 100 });
    try testing.expectEqual(@as(?Time, null), fleet.nextEventTime()); // a period without a tick fn schedules nothing
    // A delivery to it must not conjure a tick either.
    try fleet.submit(mute, "x", 0);
    _ = try fleet.advance(500);
    try testing.expectEqual(@as(u64, 0), fleet.stats(mute).ticks);
}

test "ticks: one outstanding tick per node, however many frames arrive" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node(), .tick_period_ms = 100 });
    try testing.expectEqual(@as(?Time, 100), fleet.nextEventTime());
    try fleet.submit(id, "a", 10); // before the first tick: the pending tick is reused
    try fleet.submit(id, "b", 150); // between the 1st and 2nd tick
    try fleet.submit(id, "c", 160);
    const fired = try fleet.advance(300);
    try testing.expectEqual(@as(u64, 3), fleet.stats(id).ticks); // 100, 200, 300 and no extras
    try testing.expectEqual(@as(usize, 3), echo.ticks);
    try testing.expectEqual(@as(usize, 3 + 3 * 2), fired); // 3 ticks + 3 deliveries + 3 emits
    try testing.expectEqual(@as(u64, 3), fleet.stats(id).replied);
    try testing.expectEqual(@as(u64, 3), fleet.stats(id).emitted);
}

test "ticks: unsolicited tick output is counted as a reply and emitted" {
    var echo = Echo{ .tick_payload = "tick" };
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node(), .tick_period_ms = 100 });
    _ = try fleet.advance(100);
    try testing.expectEqual(@as(u64, 1), fleet.stats(id).ticks);
    try testing.expectEqual(@as(u64, 1), fleet.stats(id).replied);
    try testing.expectEqual(@as(u64, 1), fleet.stats(id).emitted);
    try testing.expectEqual(@as(usize, 1), countKind(&fleet, .tick_replied));
    try testing.expectEqualSlices(u8, "tick", fleet.frameBytes(fleet.outbound()[0]));
}

test "ticks: a tick exactly at the end of a silent window runs" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node(), .tick_period_ms = 100 });
    try fleet.addFault(.{ .at_ms = 0, .node = id, .kind = .{ .silent = .{ .until_ms = 100 } } });
    _ = try fleet.advance(100);
    try testing.expectEqual(@as(usize, 1), echo.ticks); // t=100 >= silent_until=100
}

test "submit: a frame exactly max_frame_len long is carried; one more is refused" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{ .max_frame_len = 8 });
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    try fleet.submit(id, "12345678", 0);
    _ = try fleet.advance(10);
    try testing.expectEqual(@as(usize, 1), fleet.outbound().len);
    try testing.expectEqualSlices(u8, "12345678", fleet.frameBytes(fleet.outbound()[0]));
    try testing.expectEqual(@as(usize, 0), fleet.capacity_losses);
    try testing.expectError(error.FrameTooLarge, fleet.submit(id, "123456789", 0));
}

test "stats: dropped, duplicated, emitted and ticks are counted where they happen" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const a = try fleet.addNode(.{ .node = echo.node() });
    try fleet.addFault(.{ .at_ms = 0, .node = a, .kind = .{ .drop_next = .{ .count = 1 } } });
    _ = try fleet.advance(1);
    try fleet.submit(a, "x", 1);
    try testing.expectEqual(@as(u64, 1), fleet.stats(a).dropped_in); // one-shot drop

    var echo_b = Echo{};
    const b = try fleet.addNode(.{ .node = echo_b.node(), .link = .{ .loss_permille = 1000 } });
    try fleet.submit(b, "x", 1);
    try testing.expectEqual(@as(u64, 1), fleet.stats(b).dropped_in); // link loss
    _ = try fleet.advance(10);
    try testing.expectEqual(@as(u64, 0), fleet.stats(b).delivered);

    var echo_c = Echo{};
    const c = try fleet.addNode(.{ .node = echo_c.node(), .link = .{ .dup_permille = 1000 } });
    try fleet.submit(c, "x", 10);
    _ = try fleet.advance(20);
    // inbound duplicate +1, then each of the 2 replies is duplicated outbound +1 each
    try testing.expectEqual(@as(u64, 3), fleet.stats(c).duplicated);
    try testing.expectEqual(@as(u64, 2), fleet.stats(c).delivered);
    try testing.expectEqual(@as(u64, 4), fleet.stats(c).emitted);
}

test "stats: loss on the way out is counted as dropped_out" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    // The fault event is queued first, so it runs before the delivery: the
    // inbound roll (taken at submit) passes, the outbound roll bites.
    try fleet.addFault(.{ .at_ms = 0, .node = id, .kind = .{ .link = .{ .loss_permille = 1000 } } });
    try fleet.submit(id, "x", 0);
    _ = try fleet.advance(10);
    try testing.expectEqual(@as(u64, 1), fleet.stats(id).dropped_out);
    try testing.expectEqual(@as(usize, 0), fleet.outbound().len);
}

test "faults: delay_next applies to exactly its count of frames" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    try fleet.addFault(.{ .at_ms = 0, .node = id, .kind = .{ .delay_next = .{ .count = 1, .extra_ms = 7 } } });
    _ = try fleet.advance(1);
    try fleet.submit(id, "a", 1); // delayed to 8
    try fleet.submit(id, "b", 1); // the count is spent: delivered at 1
    _ = try fleet.advance(20);
    var times: [4]Time = undefined;
    try testing.expectEqualSlices(Time, &.{ 1, 8 }, deliveredTimes(&fleet, &times));
}

test "advance: the clock moves to the target even with no event, and a late submit is clamped to it" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    try testing.expectEqual(@as(usize, 0), try fleet.advance(100));
    try testing.expectEqual(@as(Time, 100), fleet.now);
    try fleet.submit(id, "x", 50); // in the past: clamped to now
    _ = try fleet.advance(200);
    var times: [2]Time = undefined;
    try testing.expectEqualSlices(Time, &.{100}, deliveredTimes(&fleet, &times));
    try testing.expectEqual(@as(?Time, null), fleet.nextEventTime());
}

test "submitStream: an unknown node, a bad head and a partial tail" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    var n = echo.node();
    n.framing = .iec104_apci;
    const id = try fleet.addNode(.{ .node = n });
    try testing.expectError(error.UnknownNode, fleet.submitStream(id + 1, "x", 0));

    // A bad head is handed to the responder whole and counts as fully consumed.
    const bad = [_]u8{ 0x69, 0x04, 0x07, 0x00 };
    try testing.expectEqual(@as(usize, 4), try fleet.submitStream(id, &bad, 0));
    _ = try fleet.advance(5);
    try testing.expectEqual(@as(u64, 1), fleet.stats(id).delivered);

    // One whole APDU and 3 bytes of the next: only the whole one is consumed.
    const two = [_]u8{ 0x68, 0x04, 0x07, 0x00, 0x00, 0x00, 0x68, 0x04, 0x07 };
    try testing.expectEqual(@as(usize, 6), try fleet.submitStream(id, &two, 5));
}

test "faults: a fault for a node that does not exist is ignored, not an out-of-range index" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    try fleet.addFault(.{ .at_ms = 1, .node = id + 1, .kind = .heal }); // == node count
    try fleet.addFault(.{ .at_ms = 1, .node = id + 40, .kind = .restart });
    _ = try fleet.advance(5);
    try testing.expectEqual(@as(usize, 0), echo.restarts);
    try testing.expectEqual(@as(usize, 0), countKind(&fleet, .control_applied));
}

test "faults: control that the node honours is traced applied, and trouble/restart are counted" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    try fleet.addFault(.{ .at_ms = 1, .node = id, .kind = .{ .trouble = .{ .on = true } } });
    try fleet.addFault(.{ .at_ms = 2, .node = id, .kind = .restart });
    _ = try fleet.advance(5);
    try testing.expectEqual(@as(usize, 2), countKind(&fleet, .control_applied));
    try testing.expectEqual(@as(usize, 0), countKind(&fleet, .control_unsupported));
    try testing.expectEqual(@as(u64, 1), fleet.stats(id).restarts);
    try testing.expect(echo.trouble);
}

test "faults: heal clears every behaviour fault, exactly once, and turns trouble off once" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    try fleet.addFault(.{ .at_ms = 1, .node = id, .kind = .{ .silent = .{ .until_ms = 10_000 } } });
    try fleet.addFault(.{ .at_ms = 1, .node = id, .kind = .{ .slow = .{ .extra_ms = 500, .until_ms = 10_000 } } });
    try fleet.addFault(.{ .at_ms = 1, .node = id, .kind = .{ .drop_next = .{ .count = 3 } } });
    try fleet.addFault(.{ .at_ms = 1, .node = id, .kind = .{ .dup_next = .{ .count = 3 } } });
    try fleet.addFault(.{ .at_ms = 1, .node = id, .kind = .{ .delay_next = .{ .count = 3, .extra_ms = 300 } } });
    try fleet.addFault(.{ .at_ms = 1, .node = id, .kind = .{ .trouble = .{ .on = true } } });
    try fleet.addFault(.{ .at_ms = 5, .node = id, .kind = .heal });
    _ = try fleet.advance(10);
    try testing.expectEqual(@as(usize, 1), echo.trouble_offs); // heal switched trouble off
    try testing.expect(!echo.trouble);
    // Healed: the very next frame behaves like any other.
    try fleet.submit(id, "a", 10);
    _ = try fleet.advance(11);
    try testing.expectEqual(@as(usize, 1), fleet.outbound().len);
    var times: [2]Time = undefined;
    try testing.expectEqualSlices(Time, &.{10}, deliveredTimes(&fleet, &times)); // not delayed, not dropped
    try testing.expectEqual(@as(u64, 0), fleet.stats(id).silent_drops);
    try testing.expectEqual(@as(usize, 0), countKind(&fleet, .delayed_in)); // neither slow nor delay_next survived the heal
    // A second heal must not switch trouble off again: the flag was cleared.
    try fleet.addFault(.{ .at_ms = 20, .node = id, .kind = .heal });
    _ = try fleet.advance(30);
    try testing.expectEqual(@as(usize, 1), echo.trouble_offs);
}

test "faults: a slow window ends exactly at until_ms, and a reused slot is delayed again" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    try fleet.addFault(.{ .at_ms = 0, .node = id, .kind = .{ .slow = .{ .extra_ms = 50, .until_ms = 400 } } });
    _ = try fleet.advance(1);
    try fleet.submit(id, "a", 10); // delayed to 60
    _ = try fleet.advance(70);
    // The slot "a" used goes back to the pool and is the next one handed out:
    // its `delayed` mark must have been reset, or this frame skips the window.
    try fleet.submit(id, "b", 100); // still inside the window: delayed to 150
    try fleet.submit(id, "c", 400); // exactly until_ms: not delayed
    _ = try fleet.advance(500);
    var times: [4]Time = undefined;
    // trace is time-ordered because delivery events are: 60 (a), 150 (b), 400 (c)
    try testing.expectEqualSlices(Time, &.{ 60, 150, 400 }, deliveredTimes(&fleet, &times));
}

test "partition heal: healing one partition id leaves the others cut" {
    var echo0 = Echo{};
    var echo1 = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const n0 = try fleet.addNode(.{ .node = echo0.node() });
    const n1 = try fleet.addNode(.{ .node = echo1.node() });
    const cut0 = [_]netsim.NodeId{0};
    const cut1 = [_]netsim.NodeId{1};
    const events = [_]netsim.FaultEvent{
        .{ .time = 10, .kind = .{ .partition = .{ .id = 1, .cut = &cut0 } } },
        .{ .time = 10, .kind = .{ .partition = .{ .id = 2, .cut = &cut1 } } },
        .{ .time = 20, .kind = .{ .heal = .{ .id = 2 } } },
    };
    try testing.expectEqual(@as(usize, 0), try fleet.applyNetsimTrace(&events));
    _ = try fleet.advance(25);
    try fleet.submit(n0, "a", 30);
    try fleet.submit(n1, "b", 30);
    _ = try fleet.advance(40);
    try testing.expectEqual(@as(u64, 1), fleet.stats(n0).silent_drops); // partition 1 still cut
    try testing.expectEqual(@as(u64, 0), fleet.stats(n1).silent_drops); // partition 2 healed
    try testing.expectEqual(@as(u64, 1), fleet.stats(n1).delivered);
}

test "freeSlot: the leak hook swallows exactly one slot" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{ .inflight_capacity = 8, .max_frame_len = 16 });
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    fleet.leak_slot_once = true;
    try fleet.submit(id, "a", 0);
    _ = try fleet.advance(5);
    try testing.expect(!fleet.leak_slot_once);
    try fleet.submit(id, "b", 6);
    _ = try fleet.advance(10);
    try testing.expectEqual(@as(usize, 7), fleet.free_count); // 8 minus the one leaked slot, not minus two
}

test "emit: the outbox accepts exactly its byte budget and loses the rest, counted" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{ .outbox_bytes = 8, .max_frame_len = 8 });
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    try fleet.submit(id, "abcd", 0);
    try fleet.submit(id, "efgh", 0); // 4 + 4 == 8: fits exactly
    try fleet.submit(id, "i", 0); // 9 > 8: no room
    _ = try fleet.advance(5);
    try testing.expectEqual(@as(usize, 2), fleet.outbound().len);
    try testing.expectEqualSlices(u8, "abcd", fleet.frameBytes(fleet.outbound()[0]));
    try testing.expectEqualSlices(u8, "efgh", fleet.frameBytes(fleet.outbound()[1])); // the exact fit is kept, "i" is the one lost
    try testing.expectEqual(@as(u64, 2), fleet.stats(id).emitted);
    try testing.expectEqual(@as(u64, 1), fleet.capacity_losses);
    try testing.expectEqual(@as(usize, 1), countKind(&fleet, .capacity_exhausted));
    try testing.expectEqual(@as(usize, fleet.opts.inflight_capacity), fleet.free_count); // every slot came home
}

test "sendOut: a reply with a good frame and an unparseable or truncated tail" {
    // A responder whose framing is IEC 104 APCI but whose reply is not clean.
    const Reply = struct {
        var bytes: []const u8 = &.{};
        fn deliverFn(_: *anyopaque, _: []const u8, out: []u8, _: Time) node_mod.NodeError!?[]const u8 {
            @memcpy(out[0..bytes.len], bytes);
            return out[0..bytes.len];
        }
    };
    var dummy: u8 = 0;
    var fleet = try Fleet.init(testing.allocator, .{});
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = .{
        .ctx = &dummy,
        .framing = .iec104_apci,
        .vtable = &.{ .deliver = Reply.deliverFn },
    } });

    // good frame + truncated third bytes: the whole frame goes, then the tail on its own.
    Reply.bytes = &.{ 0x68, 0x04, 0x0B, 0x00, 0x00, 0x00, 0x68, 0x04, 0x0B };
    try fleet.submit(id, "x", 0);
    _ = try fleet.advance(5);
    try testing.expectEqual(@as(usize, 2), fleet.outbound().len);
    try testing.expectEqual(@as(u32, 6), fleet.outbound()[0].len);
    try testing.expectEqual(@as(u32, 3), fleet.outbound()[1].len);
    try testing.expectEqual(@as(usize, 1), countKind(&fleet, .bad_framing));

    // nothing parseable at all (garbage head): shipped whole, flagged once more.
    Reply.bytes = &.{ 0x69, 0x04, 0x0B, 0x00 };
    try fleet.submit(id, "x", 6);
    _ = try fleet.advance(10);
    try testing.expectEqual(@as(usize, 1), fleet.outbound().len);
    try testing.expectEqual(@as(u32, 4), fleet.outbound()[0].len);
    try testing.expectEqual(@as(usize, 2), countKind(&fleet, .bad_framing));

    // good frame + garbage head: the good frame goes out once, then only the remainder.
    Reply.bytes = &.{ 0x68, 0x04, 0x0B, 0x00, 0x00, 0x00, 0x69, 0x04, 0x0B, 0x00 };
    try fleet.submit(id, "x", 11);
    _ = try fleet.advance(15);
    try testing.expectEqual(@as(usize, 2), fleet.outbound().len);
    try testing.expectEqual(@as(u32, 6), fleet.outbound()[0].len);
    try testing.expectEqual(@as(u32, 4), fleet.outbound()[1].len);
    try testing.expectEqual(@as(usize, 3), countKind(&fleet, .bad_framing));
}

test "trace: payload offsets, ring wrap and the running total" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{ .trace_capacity = 4, .trace_bytes = 64 });
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    try fleet.submit(id, "abc", 0);
    _ = try fleet.advance(1);
    // delivered(abc), replied(abc), emitted(abc): payloads stored back to back
    var buf: [8]TraceEntry = undefined;
    const t = fleet.traceInto(&buf);
    try testing.expectEqual(@as(usize, 3), t.len);
    try testing.expectEqual(@as(u32, 0), t[0].off);
    try testing.expectEqual(@as(u32, 3), t[1].off);
    try testing.expectEqual(@as(u32, 6), t[2].off);
    for (t) |e| {
        try testing.expectEqual(@as(u32, 3), e.len);
        try testing.expectEqualSlices(u8, "abc", fleet.traceBytes(e));
    }
    try testing.expectEqual(@as(usize, 9), fleet.trace_used);
    try testing.expectEqual(@as(u64, 3), fleet.trace_total);

    // Two more frames overflow the 4-entry ring: the OLDEST entries go, order is kept.
    try fleet.submit(id, "de", 2);
    try fleet.submit(id, "f", 3);
    _ = try fleet.advance(10);
    try testing.expectEqual(@as(u64, 9), fleet.trace_total);
    try testing.expectEqual(@as(usize, 4), fleet.traceLen());
    const t2 = fleet.traceInto(&buf);
    try testing.expectEqual(@as(usize, 4), t2.len);
    // The last four entries are: emitted(de)? order by time: de@2: delivered, replied, emitted; f@3: ...
    try testing.expectEqual(TraceKind.emitted, t2[3].kind);
    try testing.expectEqualSlices(u8, "f", fleet.traceBytes(t2[3]));
    try testing.expectEqual(TraceKind.replied, t2[2].kind);
    try testing.expectEqualSlices(u8, "f", fleet.traceBytes(t2[2]));
    try testing.expectEqualSlices(u8, "f", fleet.traceBytes(t2[1]));
    try testing.expect(t2[0].time <= t2[1].time);
}

test "trace: a fleet with no trace ring still fingerprints and runs" {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{ .trace_capacity = 0 });
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node() });
    const before = fleet.fingerprint;
    try fleet.submit(id, "abc", 0);
    _ = try fleet.advance(5);
    try testing.expect(fleet.fingerprint != before);
    try testing.expectEqual(@as(usize, 0), fleet.traceLen());
    try testing.expectEqual(@as(usize, 1), fleet.outbound().len);
}

/// Find a seed whose first two link-PRNG draws (in [0,1000)) satisfy `pred`.
fn seedWhere(pred: *const fn (u16, u16) bool) u64 {
    var seed: u64 = 1;
    while (true) : (seed += 1) {
        var p = std.Random.DefaultPrng.init(seed);
        const r = p.random();
        const a = r.uintLessThan(u16, 1000);
        const b = r.uintLessThan(u16, 1000);
        if (pred(a, b)) return seed;
    }
}

fn dupFires(seed: u64, link: LinkFaults) !bool {
    var echo = Echo{};
    var fleet = try Fleet.init(testing.allocator, .{ .seed = seed });
    defer fleet.deinit();
    const id = try fleet.addNode(.{ .node = echo.node(), .link = link });
    try fleet.submit(id, "x", 0);
    return fleet.stats(id).duplicated != 0; // inbound duplicate decision only: nothing advanced yet
}

test "link PRNG: a rate of 1000 and a zero jitter span draw nothing; < is strict" {
    const P = struct {
        fn differ(a: u16, b: u16) bool {
            return (a < 500) != (b < 500);
        }
        fn mid(a: u16, _: u16) bool {
            return a >= 1 and a < 999;
        }
    };
    const s = seedWhere(&P.differ);
    var p = std.Random.DefaultPrng.init(s);
    const first = p.random().uintLessThan(u16, 1000);
    // reorder_permille = 1000 must not consume a draw: the dup roll then sees draw #1.
    try testing.expectEqual(first < 500, try dupFires(s, .{ .reorder_permille = 1000, .dup_permille = 500 }));
    // a zero jitter span must not consume a draw either.
    try testing.expectEqual(first < 500, try dupFires(s, .{ .jitter_ms = 0, .dup_permille = 500 }));
    // The roll is strictly less than the rate: rate == draw does not fire.
    const s2 = seedWhere(&P.mid);
    var p2 = std.Random.DefaultPrng.init(s2);
    const d = p2.random().uintLessThan(u16, 1000);
    try testing.expect(!try dupFires(s2, .{ .dup_permille = d }));
    try testing.expect(try dupFires(s2, .{ .dup_permille = d + 1 }));
}

test "times and counts as large as they go saturate instead of overflowing" {
    const top = std.math.maxInt(u64);
    var f = try Fleet.init(testing.allocator, .{});
    defer f.deinit();
    var e: Echo = .{ .tick_payload = "t" };
    const link: LinkFaults = .{ .delay_ms = top, .jitter_ms = top, .reorder_permille = 1000, .reorder_extra_ms = top };
    const id = try f.addNode(.{ .node = e.node(), .link = link, .tick_period_ms = top });
    for (0..2) |_| {
        try f.addFault(.{ .at_ms = 0, .node = id, .kind = .{ .drop_next = .{ .count = std.math.maxInt(u32) } } });
        try f.addFault(.{ .at_ms = 0, .node = id, .kind = .{ .dup_next = .{ .count = std.math.maxInt(u32) } } });
        try f.addFault(.{ .at_ms = 0, .node = id, .kind = .{ .delay_next = .{ .count = std.math.maxInt(u32), .extra_ms = top } } });
    }
    _ = try f.advance(1);
    try f.addFault(.{ .at_ms = 2, .node = id, .kind = .heal });
    _ = try f.advance(2);
    try f.submit(id, "a", 3); // delayed to the end of time on the way in
    try f.addFault(.{ .at_ms = 4, .node = id, .kind = .{ .delay_next = .{ .count = 1, .extra_ms = top } } });
    _ = try f.advance(4);
    try f.submit(id, "b", 5);
    _ = try f.advance(1000);
    try testing.expectEqual(@as(usize, 0), f.outbound().len);
    // Slow and late: the second delivery and the reply saturate too.
    var g = try Fleet.init(testing.allocator, .{});
    defer g.deinit();
    var e2: Echo = .{};
    const id2 = try g.addNode(.{ .node = e2.node(), .link = .{ .delay_ms = 10, .reorder_permille = 1000, .reorder_extra_ms = top - 20 } });
    try g.addFault(.{ .at_ms = 0, .node = id2, .kind = .{ .slow = .{ .extra_ms = top, .until_ms = top } } });
    try g.submit(id2, "c", 0);
    _ = try g.advance(top);
    try testing.expectEqual(@as(usize, 1), g.outbound().len);
    // A tick's frame leaves over the same link: delay, jitter and reorder add up on the way out.
    var h = try Fleet.init(testing.allocator, .{});
    defer h.deinit();
    var e3: Echo = .{ .tick_payload = "t" };
    _ = try h.addNode(.{ .node = e3.node(), .link = link, .tick_period_ms = 1 });
    _ = try h.advance(1);
    try testing.expectEqual(@as(usize, 1), e3.ticks);
    try testing.expectEqual(@as(usize, 0), h.outbound().len);
    try testing.expectEqual(@as(?Time, 2), h.nextEventTime());
}

test "at the end of time a periodic signal and tick fire once and stop" {
    const top = std.math.maxInt(u64);
    var f = try Fleet.init(testing.allocator, .{});
    defer f.deinit();
    var e: Echo = .{};
    _ = try f.addNode(.{ .node = e.node() });
    var signal: Signal = .{ .driver = .{ .constant = .{ .value = 1 } }, .sinks = &.{}, .period_ms = 7, .start_ms = top - 3 };
    try f.addSignal(&signal);
    _ = try f.advance(top);
    // At `top - 3`, then once more at the end of time itself.
    try testing.expectEqual(@as(u64, 2), signal.fires);
    // A node that joins now: its first tick is due at the end of time, and it is the last.
    var e2: Echo = .{};
    _ = try f.addNode(.{ .node = e2.node(), .tick_period_ms = 5 });
    _ = try f.advance(top);
    try testing.expectEqual(@as(usize, 1), e2.ticks);
    // A node with its own deadline, always overdue, submitted to at the end of time.
    var due: Overdue = .{};
    const id = try f.addNode(.{ .node = due.node() });
    try f.submit(id, "x", top);
    _ = try f.advance(top);
    try testing.expectEqual(@as(usize, 0), due.ticks);
}

test "a pool that does not fit, a node or a frame that does not exist: no panic" {
    const huge = std.math.maxInt(usize);
    try testing.expectError(error.OutOfMemory, Fleet.init(testing.allocator, .{ .inflight_capacity = 3, .max_frame_len = huge / 2 }));
    try testing.expectError(error.OutOfMemory, Fleet.init(testing.allocator, .{ .inflight_capacity = huge, .max_frame_len = 1 }));
    var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, Fleet.init(failing.allocator(), .{ .inflight_capacity = @as(usize, std.math.maxInt(u32)) + 1, .max_frame_len = 0 }));
    try testing.expect(!failing.has_induced_failure);
    var f = try Fleet.init(testing.allocator, .{ .outbox_bytes = 16, .trace_bytes = 16 });
    defer f.deinit();
    try testing.expectEqual(NodeStats{}, f.stats(0));
    try testing.expectEqual(@as(u64, 0), f.tagOf(7));
    try testing.expectEqual(Protocol.custom, f.protocolOf(std.math.maxInt(NodeId)));
    for ([_][2]u32{ .{ 17, 0 }, .{ 0, 17 }, .{ 8, 9 } }) |c| {
        try testing.expectEqual(@as(usize, 0), f.frameBytes(.{ .node = 0, .time = 0, .off = c[0], .len = c[1] }).len);
        try testing.expectEqual(@as(usize, 0), f.traceBytes(.{ .time = 0, .node = 0, .kind = .delivered, .off = c[0], .len = c[1] }).len);
    }
    try testing.expectEqual(@as(usize, 16), f.frameBytes(.{ .node = 0, .time = 0, .off = 0, .len = 16 }).len);
}

test "submitStream: junk behind a good frame does not deliver the good frame twice" {
    var f = try Fleet.init(testing.allocator, .{});
    defer f.deinit();
    var e: Echo = .{};
    var n = e.node();
    n.framing = .modbus_tcp;
    const id = try f.addNode(.{ .node = n });
    const good = [_]u8{ 0, 1, 0, 0, 0, 2, 1, 3 };
    const bytes = good ++ @as([9]u8, @splat(0xFF));
    try testing.expectEqual(bytes.len, try f.submitStream(id, &bytes, 0));
    _ = try f.advance(0);
    try testing.expectEqual(@as(usize, 2), f.outbound().len);
    try testing.expectEqualSlices(u8, &good, f.frameBytes(f.outbound()[0]));
    try testing.expectEqual(@as(usize, 9), f.frameBytes(f.outbound()[1]).len);
}

/// A node whose deadline is always now or earlier.
const Overdue = struct {
    ticks: usize = 0,

    fn node(self: *Overdue) Node {
        return .{ .ctx = self, .vtable = &.{ .deliver = deliverFn, .tick = tickFn, .nextDeadline = deadlineFn } };
    }

    fn deliverFn(_: *anyopaque, _: []const u8, _: []u8, _: Time) node_mod.NodeError!?[]const u8 {
        return null;
    }

    fn tickFn(ctx: *anyopaque, _: []u8, _: Time) node_mod.NodeError!?[]const u8 {
        const self: *Overdue = @ptrCast(@alignCast(ctx));
        self.ticks += 1;
        return null;
    }

    fn deadlineFn(_: *anyopaque, _: Time) ?Time {
        return 0;
    }
};
