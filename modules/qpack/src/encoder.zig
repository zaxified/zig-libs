// SPDX-License-Identifier: MIT

//! The QPACK encoder (RFC 9204): produces the encoder stream and encoded
//! field sections, and reads the peer's decoder stream.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const static_table = @import("static_table.zig").table;
const wire = @import("wire.zig");
const table_mod = @import("table.zig");
const common = @import("common.zig");
const wipe = @import("wipe.zig");
const Table = table_mod.Table;
const Field = common.Field;

const entry_overhead = table_mod.entry_overhead;

/// Upper bound of `Options.max_unacked_sections`.
pub const max_unacked_sections_limit: u32 = 4096;

/// A name of the static table and the indexes carrying it, ascending (Appendix
/// A lists the entries of one name in up to two runs).
const StaticName = struct { name: []const u8, run: []const u8 };

const static_names = blk: {
    @setEvalBranchQuota(400_000);
    var names: [static_table.len]StaticName = undefined;
    var n: usize = 0;
    for (static_table, 0..) |e, i| {
        for (static_table[0..i]) |prev| {
            if (std.mem.eql(u8, prev.name, e.name)) break;
        } else {
            var run: []const u8 = &.{};
            for (static_table, 0..) |other, j| {
                if (std.mem.eql(u8, other.name, e.name)) run = run ++ &[_]u8{@intCast(j)};
            }
            names[n] = .{ .name = e.name, .run = run };
            n += 1;
        }
    }
    break :blk names[0..n].*;
};

const name_slot_bits = 7;

/// The slot of a name of at least two octets. The multiplier was searched for:
/// it gives every static name a slot of its own (checked at compile time).
fn nameSlot(name: []const u8) usize {
    const key = @as(u32, @truncate(name.len)) | @as(u32, name[name.len - 1]) << 8 | @as(u32, name[name.len - 2]) << 16;
    return (key *% 0x4d6b941) >> (32 - name_slot_bits);
}

const no_name = static_names.len;

/// Slot -> index into `static_names`, or `no_name`.
const name_slots = blk: {
    @setEvalBranchQuota(10_000);
    var slots: [1 << name_slot_bits]u8 = @splat(no_name);
    for (static_names, 0..) |s, i| {
        const slot = &slots[nameSlot(s.name)];
        if (slot.* != no_name) @compileError("two static names share a slot");
        slot.* = i;
    }
    break :blk slots;
};

/// The static indexes carrying `name`, or null.
fn staticName(name: []const u8) ?[]const u8 {
    if (name.len < 2) return null;
    const i = name_slots[nameSlot(name)];
    if (i == no_name or !std.mem.eql(u8, static_names[i].name, name)) return null;
    return static_names[i].run;
}

/// The static entry holding exactly (name of `run`, `value`), else null.
fn staticExact(run: []const u8, value: []const u8) ?u8 {
    for (run) |i| {
        if (std.mem.eql(u8, static_table[i].value, value)) return i;
    }
    return null;
}

pub const Encoder = struct {
    gpa: Allocator,
    options: Options,
    table: Table = .{},
    peer: ?PeerSettings = null,
    /// floor(peer max capacity / 32), for the Required Insert Count.
    max_entries: u64 = 0,
    /// Insertions the decoder has acknowledged (2.1.4).
    known_received: u64 = 0,
    /// Field sections with dynamic references not yet acknowledged, oldest
    /// first.
    sections: std.ArrayList(Section) = .empty,
    /// Per stream: how many entries of `sections` and the highest Required
    /// Insert Count among them.
    streams: std.AutoHashMapUnmanaged(u62, Stream) = .empty,
    /// Streams at risk of blocking (2.1.2): element i counts those whose
    /// highest Required Insert Count is `known_received + 1 + i`. Its length
    /// is at most the unacknowledged entries, none of which can be evicted.
    risk: std.Deque(u32) = .empty,
    /// The sum of `risk`.
    risk_streams: u32 = 0,
    /// Lowest `min_ref` of `sections` (maxInt when none), valid unless
    /// `min_ref_stale`.
    min_ref_cache: u64 = std.math.maxInt(u64),
    min_ref_stale: bool = false,
    /// Sections visited by walks over `sections` for `min_ref_cache`.
    scanned: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},
    /// Newest absolute index holding a hash of a (name, value) / a name.
    pair_index: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    name_index: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    /// Hashes of the fields recently encoded and not in the table: a field
    /// seen twice is worth a table entry once entries have to be evicted.
    history: [history_len]u64 = @splat(0),
    /// Entries removed from each map since it was last rehashed.
    removed: struct { pair: usize = 0, name: usize = 0, streams: usize = 0 } = .{},
    history_at: usize = 0,
    /// A decoder instruction cut by a chunk boundary.
    partial: [wire.max_int_len]u8 = undefined,
    partial_len: usize = 0,

    const history_len = 128;

    pub const Policy = enum {
        /// No dynamic table: static references and literals only.
        static_only,
        /// The dynamic table, referencing only entries the decoder has
        /// acknowledged: a section is never blocked.
        dynamic_no_blocking,
        /// Also reference unacknowledged entries, on at most the peer's
        /// SETTINGS_QPACK_BLOCKED_STREAMS streams.
        dynamic_blocking,
    };

    pub const Options = struct {
        policy: Policy = .dynamic_blocking,
        /// Our cap of the table capacity; the peer's setting caps it too.
        max_table_capacity: usize = 4096,
        huffman: wire.HuffmanMode = .auto,
        /// Treat `isDefaultSensitive` fields as `sensitive`.
        default_sensitive: bool = true,
        /// Field sections tracked at once; beyond it sections stop using the
        /// dynamic table. Clamped to `max_unacked_sections_limit`.
        max_unacked_sections: u32 = 1024,
    };

    /// The decoder's SETTINGS (RFC 9204 5).
    pub const PeerSettings = common.Settings;

    const Stream = struct { sections: u32, max_required: u64 };

    const Section = struct {
        stream_id: u62,
        /// Required Insert Count.
        required: u64,
        /// Lowest absolute index referenced: with FIFO eviction, nothing else
        /// is needed to know what may go (2.1.1).
        min_ref: u64,
    };

    pub const DecoderStreamError = error{
        /// QPACK_DECODER_STREAM_ERROR: a connection error.
        DecoderStreamError,
    };

    pub const TableError = error{
        /// Dynamic table not in use (policy, or the peer's capacity is 0).
        NotEnabled,
        /// Above the peer's or our own maximum.
        CapacityTooLarge,
        /// Would evict an entry that is unacknowledged or referenced.
        CapacityBlocked,
    } || Allocator.Error;

    pub fn init(gpa: Allocator, options: Options) Encoder {
        var o = options;
        o.max_table_capacity = @min(o.max_table_capacity, table_mod.max_capacity_limit);
        o.max_unacked_sections = @min(o.max_unacked_sections, max_unacked_sections_limit);
        return .{ .gpa = gpa, .options = o };
    }

    pub fn deinit(e: *Encoder) void {
        e.table.deinit(e.gpa);
        e.sections.deinit(e.gpa);
        e.streams.deinit(e.gpa);
        e.risk.deinit(e.gpa);
        e.pair_index.deinit(e.gpa);
        e.name_index.deinit(e.gpa);
        e.* = undefined;
    }

    /// Record the peer's SETTINGS. Unless the policy is static only, this
    /// sets the table capacity and appends the instruction to `instructions`
    /// (grown, like every output list, with the encoder's allocator). Before it,
    /// the encoder uses no dynamic table (3.2.3).
    ///
    /// With 0-RTT, call it with the remembered values and again with those of
    /// the SETTINGS frame: a capacity of 0 may become any value and the blocked
    /// streams may rise. A changed non-zero capacity is `DecoderStreamError`
    /// (QPACK_DECODER_STREAM_ERROR, RFC 9204 3.2.3); fewer blocked streams is
    /// `SettingsReduced` (H3_SETTINGS_ERROR, 0x109, RFC 9114 7.2.4.2). Both
    /// close the connection; neither changes the encoder.
    pub fn setPeerSettings(
        e: *Encoder,
        settings: PeerSettings,
        instructions: *std.ArrayList(u8),
    ) error{ DecoderStreamError, SettingsReduced, OutOfMemory }!void {
        const old: PeerSettings = e.peer orelse .{};
        if (old.max_table_capacity != 0 and settings.max_table_capacity != old.max_table_capacity)
            return error.DecoderStreamError;
        if (settings.max_blocked_streams < old.max_blocked_streams) return error.SettingsReduced;
        const capacity: usize = @intCast(@min(settings.max_table_capacity, e.options.max_table_capacity));
        // Only the first non-zero capacity is applied: `setTableCapacity` may
        // have lowered it since.
        if (old.max_table_capacity == 0 and e.options.policy != .static_only and capacity != 0) {
            try wire.appendInt(e.gpa, instructions, 0x20, 5, capacity);
            e.table.setCapacity(e.gpa, capacity);
        }
        e.peer = settings;
        e.max_entries = settings.max_table_capacity / entry_overhead;
    }

    fn capacityLimit(e: *const Encoder) usize {
        const peer = e.peer orelse return 0;
        return @intCast(@min(peer.max_table_capacity, e.options.max_table_capacity));
    }

    /// Change the table capacity (Set Dynamic Table Capacity, 4.3.1).
    pub fn setTableCapacity(e: *Encoder, capacity: usize, instructions: *std.ArrayList(u8)) TableError!void {
        // With no table no instruction may be sent at all (3.2.3).
        if (e.options.policy == .static_only or e.capacityLimit() == 0) return error.NotEnabled;
        if (capacity > e.capacityLimit()) return error.CapacityTooLarge;
        if (e.table.size > capacity and e.table.bytesBelow(e.evictLimit(e.sectionsMinRef())) < e.table.size - capacity)
            return error.CapacityBlocked;
        try wire.appendInt(e.gpa, instructions, 0x20, 5, capacity);
        while (e.table.size > capacity) e.evictOldest();
        e.table.setCapacity(e.gpa, capacity);
    }

    /// Insert `field` without sending a section (a speculative insert, 2.1).
    /// False when it does not fit without evicting an entry still needed.
    pub fn insert(e: *Encoder, field: Field, instructions: *std.ArrayList(u8)) TableError!bool {
        if (e.options.policy == .static_only or e.table.capacity == 0) return error.NotEnabled;
        if (field.sensitive or (e.options.default_sensitive and common.isDefaultSensitive(field))) return false;
        const limit = e.evictLimit(e.sectionsMinRef());
        var credit: usize = std.math.maxInt(usize);
        return (try e.tryInsert(field, limit, instructions, &credit)) != null;
    }

    /// Duplicate the entry at encoder-stream relative index `index` (0 = the
    /// newest). False when there is no such entry or no room.
    pub fn duplicate(e: *Encoder, index: u64, instructions: *std.ArrayList(u8)) TableError!bool {
        if (e.options.policy == .static_only or e.table.capacity == 0) return error.NotEnabled;
        const count = e.table.insertCount();
        if (index >= count or e.table.get(count - 1 - index) == null) return false;
        const limit = e.evictLimit(e.sectionsMinRef());
        var credit: usize = std.math.maxInt(usize);
        return (try e.tryDuplicate(count - 1 - index, limit, instructions, &credit)) != null;
    }

    // ── decoder stream ──────────────────────────────────────────────────

    /// Process octets of the peer's decoder stream, cut anywhere. After an
    /// error the encoder must not be used again.
    pub fn feedDecoderStream(e: *Encoder, bytes: []const u8) DecoderStreamError!void {
        for (bytes) |b| {
            if (e.partial_len == e.partial.len) return error.DecoderStreamError;
            e.partial[e.partial_len] = b;
            e.partial_len += 1;
            const first = e.partial[0];
            const prefix: u4 = if (first & 0x80 != 0) 7 else 6;
            const int = wire.decodeInt(e.partial[0..e.partial_len], prefix) catch |err| switch (err) {
                error.Truncated => continue,
                error.IntegerOverflow => return error.DecoderStreamError,
            };
            e.partial_len = 0;
            if (first & 0x80 != 0) {
                try e.sectionAck(@intCast(int.value));
            } else if (first & 0x40 != 0) {
                e.cancel(@intCast(int.value));
            } else {
                if (int.value == 0 or int.value > e.table.insertCount() - e.known_received)
                    return error.DecoderStreamError;
                e.advanceKnown(e.known_received + int.value);
            }
        }
    }

    fn sectionAck(e: *Encoder, stream_id: u62) DecoderStreamError!void {
        const st = e.streams.getPtr(stream_id) orelse return error.DecoderStreamError;
        for (e.sections.items, 0..) |s, i| {
            if (s.stream_id != stream_id) continue;
            e.advanceKnown(@max(e.known_received, s.required));
            e.forgetMinRef(s.min_ref);
            _ = e.sections.orderedRemove(i);
            break;
        }
        st.sections -= 1;
        // What is left of a stream never exceeds what was just acknowledged
        // or still counts it: `advanceKnown` has taken it out of `risk`.
        if (st.sections == 0) {
            _ = e.streams.remove(stream_id);
            tidy(&e.streams, &e.removed.streams);
        }
    }

    fn cancel(e: *Encoder, stream_id: u62) void {
        const st = e.streams.fetchRemove(stream_id) orelse return;
        tidy(&e.streams, &e.removed.streams);
        if (st.value.max_required > e.known_received) e.leaveRisk(st.value.max_required);
        var n: usize = 0;
        for (e.sections.items) |s| {
            if (s.stream_id == stream_id) {
                e.forgetMinRef(s.min_ref);
                continue;
            }
            e.sections.items[n] = s;
            n += 1;
        }
        e.sections.items.len = n;
    }

    // ── streams at risk ─────────────────────────────────────────────────

    /// The Known Received Count rises: the streams it covers are no longer at
    /// risk. Costs the rise, which over a connection is the insert count.
    fn advanceKnown(e: *Encoder, to: u64) void {
        var by = to - e.known_received;
        while (by != 0) : (by -= 1) e.risk_streams -= e.risk.popFront() orelse break;
        e.known_received = to;
    }

    /// A stream whose highest Required Insert Count was `required` (above the
    /// Known Received Count) no longer counts at that value.
    fn leaveRisk(e: *Encoder, required: u64) void {
        e.risk.atPtr(@intCast(required - e.known_received - 1)).* -= 1;
        e.risk_streams -= 1;
    }

    /// Count a stream at `required` (above the Known Received Count); the
    /// deque has room.
    fn enterRisk(e: *Encoder, required: u64) void {
        const at: usize = @intCast(required - e.known_received - 1);
        while (e.risk.len <= at) e.risk.pushBackAssumeCapacity(0);
        e.risk.atPtr(at).* += 1;
        e.risk_streams += 1;
    }

    // ── table bookkeeping ───────────────────────────────────────────────

    fn forgetMinRef(e: *Encoder, min_ref: u64) void {
        if (min_ref == e.min_ref_cache) e.min_ref_stale = true;
    }

    /// Lowest index any tracked section references. A walk only after a
    /// section that held the minimum has gone, so a peer that acknowledges
    /// nothing costs none.
    fn sectionsMinRef(e: *Encoder) u64 {
        if (e.min_ref_stale) {
            var min: u64 = std.math.maxInt(u64);
            for (e.sections.items) |s| min = @min(min, s.min_ref);
            if (builtin.is_test) e.scanned += e.sections.items.len;
            e.min_ref_cache = min;
            e.min_ref_stale = false;
        }
        return e.min_ref_cache;
    }

    /// Entries below the returned absolute index may be evicted: acknowledged
    /// and not referenced (2.1.1). `min_ref` is the lowest index in use.
    fn evictLimit(e: *const Encoder, min_ref: u64) u64 {
        return @min(e.known_received, min_ref);
    }

    fn hashName(name: []const u8) u64 {
        return std.hash.Wyhash.hash(0, name);
    }
    fn hashPair(name_hash: u64, value: []const u8) u64 {
        return std.hash.Wyhash.hash(name_hash, value);
    }

    /// std's maps leave a tombstone where an entry was removed and never
    /// rehash on their own, so after long churn a missed lookup walks most of
    /// the map. Rehash in place once more than an eighth of the capacity has
    /// been removed: O(1) amortised, and with std's 80 % load some slots (at
    /// least about one in thirteen) stay free.
    fn tidy(map: anytype, removed: *usize) void {
        removed.* += 1;
        if (removed.* <= map.capacity() / 8) return;
        map.rehash(std.hash_map.AutoContext(@FieldType(@TypeOf(map.*).KV, "key")){});
        removed.* = 0;
    }

    fn evictOldest(e: *Encoder) void {
        const abs = e.table.dropped;
        const old = e.table.get(abs) orelse return;
        const nh = hashName(old.name());
        const ph = hashPair(nh, old.value());
        if (e.name_index.get(nh) == abs) {
            _ = e.name_index.remove(nh);
            tidy(&e.name_index, &e.removed.name);
        }
        if (e.pair_index.get(ph) == abs) {
            _ = e.pair_index.remove(ph);
            tidy(&e.pair_index, &e.removed.pair);
        }
        e.table.evictOldest(e.gpa);
    }

    /// Commit a prepared entry, keeping the maps in step with the eviction.
    fn add(e: *Encoder, p: Table.Pending) void {
        const size = p.name.bytes.len + p.value.bytes.len + entry_overhead;
        while (e.table.size + size > e.table.capacity) e.evictOldest();
        const abs = e.table.insertCount();
        const nh = hashName(p.name.bytes);
        const ph = hashPair(nh, p.value.bytes);
        e.table.commit(e.gpa, p);
        e.name_index.putAssumeCapacity(nh, abs);
        e.pair_index.putAssumeCapacity(ph, abs);
    }

    fn reserveIndex(e: *Encoder) Allocator.Error!void {
        try e.name_index.ensureUnusedCapacity(e.gpa, 1);
        try e.pair_index.ensureUnusedCapacity(e.gpa, 1);
    }

    /// Whether `size` octets can be made free by evicting entries below `limit`.
    fn fits(e: *const Encoder, size: usize, limit: u64) bool {
        if (size > e.table.capacity) return false;
        const free = e.table.capacity - e.table.size;
        return size <= free or e.table.bytesBelow(limit) >= size - free;
    }

    fn findPair(e: *const Encoder, f: Field) ?u64 {
        const abs = e.pair_index.get(hashPair(hashName(f.name), f.value)) orelse return null;
        const entry = e.table.get(abs) orelse return null;
        if (!std.mem.eql(u8, entry.name(), f.name) or !std.mem.eql(u8, entry.value(), f.value)) return null;
        return abs;
    }

    fn findName(e: *const Encoder, name: []const u8) ?u64 {
        const abs = e.name_index.get(hashName(name)) orelse return null;
        const entry = e.table.get(abs) orelse return null;
        if (!std.mem.eql(u8, entry.name(), name)) return null;
        return abs;
    }

    /// Insert `f` if it fits the table and its instruction fits `credit`
    /// (which it then lowers); returns its absolute index.
    fn tryInsert(e: *Encoder, f: Field, limit: u64, instructions: *std.ArrayList(u8), credit: *usize) Allocator.Error!?u64 {
        const size = f.name.len +| f.value.len +| entry_overhead;
        if (!e.fits(size, limit)) return null;
        // Huffman codes an octet in 5 bits at best: do not write what cannot fit.
        if (f.value.len / 8 *| 5 >= credit.*) return null;
        try e.reserveIndex();
        // A name reference: static, else the newest entry of the name. A
        // decoder resolves it before it evicts, so the entry need not survive.
        const run = staticName(f.name);
        const named: ?u64 = if (run == null) e.findName(f.name) else null;
        const name: table_mod.Source = if (run) |r|
            .{ .share = .{ .bytes = static_table[r[0]].name } }
        else if (named) |abs|
            .{ .share = e.table.get(abs).?.name_str }
        else
            .{ .copy = f.name };
        const p = try e.table.prepare(e.gpa, name, .{ .copy = f.value });
        errdefer p.release(e.gpa);
        // Never half an instruction: a failure below takes back what it wrote.
        const start = instructions.items.len;
        errdefer instructions.shrinkRetainingCapacity(start);
        if (run) |r| {
            try wire.appendInt(e.gpa, instructions, 0xc0, 6, r[0]);
        } else if (named) |abs| {
            try wire.appendInt(e.gpa, instructions, 0x80, 6, e.table.insertCount() - 1 - abs);
        } else {
            try wire.appendString(e.gpa, instructions, 0x40, 5, f.name, e.options.huffman);
        }
        try wire.appendString(e.gpa, instructions, 0x00, 7, f.value, e.options.huffman);
        if (!takeCredit(instructions, start, credit)) {
            p.release(e.gpa);
            return null;
        }
        const abs = e.table.insertCount();
        e.add(p);
        return abs;
    }

    /// Charge the instruction written from `start` on against `credit`, or
    /// take it back if it is larger (RFC 9204 2.1.3: whole or not at all).
    fn takeCredit(instructions: *std.ArrayList(u8), start: usize, credit: *usize) bool {
        const len = instructions.items.len - start;
        if (len > credit.*) {
            instructions.shrinkRetainingCapacity(start);
            return false;
        }
        credit.* -= len;
        return true;
    }

    fn tryDuplicate(e: *Encoder, abs: u64, limit: u64, instructions: *std.ArrayList(u8), credit: *usize) Allocator.Error!?u64 {
        const old = e.table.get(abs) orelse return null;
        if (!e.fits(old.size(), limit)) return null;
        try e.reserveIndex();
        const p = try e.table.prepare(e.gpa, .{ .share = old.name_str }, .{ .share = old.value_str });
        errdefer p.release(e.gpa);
        const start = instructions.items.len;
        try wire.appendInt(e.gpa, instructions, 0x00, 5, e.table.insertCount() - 1 - abs);
        if (!takeCredit(instructions, start, credit)) {
            p.release(e.gpa);
            return null;
        }
        const new = e.table.insertCount();
        e.add(p);
        return new;
    }

    // ── field sections ──────────────────────────────────────────────────

    /// What one section may reference.
    const Ctx = struct {
        base: u64,
        /// Unacknowledged entries may be referenced.
        blocking: bool,
        /// The dynamic table may be referenced at all.
        tracking: bool,
        /// Lowest index any unacknowledged section references.
        min_ref: u64,
        /// Lowest and one past the highest referenced by this one.
        own_min: u64 = std.math.maxInt(u64),
        required: u64 = 0,
        /// Encoder stream octets the caller still has credit for.
        credit: usize,

        fn usable(c: *const Ctx, e: *const Encoder, abs: u64) bool {
            return c.tracking and (c.blocking or abs < e.known_received);
        }

        fn limit(c: *const Ctx, e: *const Encoder) u64 {
            return e.evictLimit(@min(c.min_ref, c.own_min));
        }

        fn use(c: *Ctx, abs: u64) void {
            c.own_min = @min(c.own_min, abs);
            c.required = @max(c.required, abs + 1);
        }
    };

    /// Whether `stream_id` may take a reference the decoder has not seen:
    /// it is at risk already, or another stream may be (2.1.2).
    fn blockingAllowed(e: *const Encoder, stream_id: u62) bool {
        const peer = e.peer orelse return false;
        if (e.options.policy != .dynamic_blocking or peer.max_blocked_streams == 0) return false;
        if (e.risk_streams < peer.max_blocked_streams) return true;
        const st = e.streams.get(stream_id) orelse return false;
        return st.max_required > e.known_received;
    }

    /// Encode `fields` as one section of `stream_id`: the section is appended
    /// to `section`, the instructions it needs to `instructions`. Both must
    /// reach the peer, in order, or the connection is broken.
    ///
    /// On `OutOfMemory` `section` is as it was, and `instructions` holds whole
    /// instructions the encoder's table already contains: send them all the
    /// same. The encoder stays usable.
    pub fn encodeSection(
        e: *Encoder,
        stream_id: u62,
        fields: []const Field,
        section: *std.ArrayList(u8),
        instructions: *std.ArrayList(u8),
    ) Allocator.Error!void {
        return e.encodeSectionWith(stream_id, fields, section, instructions, .{});
    }

    /// What `encodeSectionWith` is told beyond the fields.
    pub const SectionOptions = struct {
        /// Append at most this many octets to `instructions`: what the
        /// encoder stream's and the connection's flow control can still take,
        /// after anything queued and not yet sent (RFC 9204 2.1.3).
        /// Instructions are appended whole or not at all; where one does not
        /// fit, the field is sent without inserting it, so with 0 nothing is
        /// written and only entries already in the table are referred to. The
        /// section stays decodable.
        max_instruction_octets: usize = std.math.maxInt(usize),
        /// Element i true: never insert `fields[i]` into the dynamic table,
        /// for a value that will not repeat. It is still sent as a reference
        /// where the static or dynamic table holds it, or its name, and unlike
        /// `Field.sensitive` it sets no 'N' bit and keeps Huffman coding.
        /// Fields past the end of the slice are not marked.
        no_index: []const bool = &.{},
    };

    /// `encodeSection` with `SectionOptions`.
    pub fn encodeSectionWith(
        e: *Encoder,
        stream_id: u62,
        fields: []const Field,
        section: *std.ArrayList(u8),
        instructions: *std.ArrayList(u8),
        options: SectionOptions,
    ) Allocator.Error!void {
        const enabled = e.options.policy != .static_only and e.table.capacity != 0;
        var ctx: Ctx = .{
            .base = e.table.insertCount(),
            .blocking = enabled and e.blockingAllowed(stream_id),
            .tracking = enabled and e.sections.items.len < e.options.max_unacked_sections,
            .min_ref = if (enabled) e.sectionsMinRef() else std.math.maxInt(u64),
            .credit = options.max_instruction_octets,
        };
        if (ctx.tracking) {
            try e.sections.ensureUnusedCapacity(e.gpa, 1);
            try e.streams.ensureUnusedCapacity(e.gpa, 1);
        }
        const start = section.items.len;
        errdefer section.shrinkRetainingCapacity(start);
        // The prefix goes in front of the representations (4.5.1). Two octets
        // hold it whenever nothing dynamic is referred to.
        try section.appendSlice(e.gpa, &.{ 0, 0 });
        for (fields, 0..) |f, i| {
            const keep_out = i < options.no_index.len and options.no_index[i];
            try e.encodeField(&ctx, f, keep_out, section, instructions);
        }

        if (ctx.required != 0) {
            var prefix: [2 * wire.max_int_len]u8 = undefined;
            var n = wire.encodeInt(prefix[0..wire.max_int_len], 0, 8, ctx.required % (2 * e.max_entries) + 1);
            const rest = prefix[n..][0..wire.max_int_len];
            n += if (ctx.base >= ctx.required)
                wire.encodeInt(rest, 0x00, 7, ctx.base - ctx.required)
            else
                wire.encodeInt(rest, 0x80, 7, ctx.required - ctx.base - 1);
            if (ctx.required > e.known_received)
                try e.risk.ensureTotalCapacity(e.gpa, @intCast(ctx.required - e.known_received));
            try section.insertSlice(e.gpa, start + 2, prefix[2..n]);
            section.items[start..][0..2].* = prefix[0..2].*;

            e.sections.appendAssumeCapacity(.{ .stream_id = stream_id, .required = ctx.required, .min_ref = ctx.own_min });
            if (!e.min_ref_stale) e.min_ref_cache = @min(e.min_ref_cache, ctx.own_min);
            const gop = e.streams.getOrPutAssumeCapacity(stream_id);
            if (!gop.found_existing) gop.value_ptr.* = .{ .sections = 0, .max_required = 0 };
            const st = gop.value_ptr;
            st.sections += 1;
            if (ctx.required > st.max_required) {
                if (st.max_required > e.known_received) e.leaveRisk(st.max_required);
                if (ctx.required > e.known_received) e.enterRisk(ctx.required);
                st.max_required = ctx.required;
            }
        }
    }

    fn encodeField(
        e: *Encoder,
        ctx: *Ctx,
        f: Field,
        keep_out: bool,
        section: *std.ArrayList(u8),
        instructions: *std.ArrayList(u8),
    ) Allocator.Error!void {
        const run = staticName(f.name);
        const name_static: ?u8 = if (run) |r| r[0] else null;
        const sensitive = f.sensitive or (e.options.default_sensitive and common.isDefaultSensitive(f));
        if (sensitive) return e.literal(ctx, f, true, name_static, section);

        if (run) |r| if (staticExact(r, f.value)) |idx| {
            return wire.appendInt(e.gpa, section, 0xc0, 6, idx);
        };

        if (e.options.policy != .static_only and e.table.capacity != 0) {
            if (try e.dynamicRef(ctx, f, keep_out, instructions)) |abs| {
                ctx.use(abs);
                return if (abs < ctx.base)
                    wire.appendInt(e.gpa, section, 0x80, 6, ctx.base - 1 - abs)
                else
                    wire.appendInt(e.gpa, section, 0x10, 4, abs - ctx.base);
            }
        }
        return e.literal(ctx, f, false, name_static, section);
    }

    /// The dynamic entry to send `f` as, inserting or duplicating one when that
    /// helps; null to send a literal.
    fn dynamicRef(e: *Encoder, ctx: *Ctx, f: Field, keep_out: bool, instructions: *std.ArrayList(u8)) Allocator.Error!?u64 {
        const t = &e.table;
        if (e.findPair(f)) |abs| {
            // An entry near the old end is refreshed by a Duplicate, so that
            // references do not pin it (2.1.1.1).
            const entry = t.get(abs).?;
            const older: usize = @intCast(entry.end - entry.size() - t.dropped_bytes);
            // A field kept out of the table is not copied either.
            if (!keep_out and older + (t.capacity - t.size) < t.capacity / 8 and t.capacity > 0) {
                // Do not let the copy evict what this section references.
                if (try e.tryDuplicate(abs, ctx.limit(e), instructions, &ctx.credit)) |new| {
                    if (ctx.usable(e, new)) return new;
                }
            }
            return if (t.get(abs) != null and ctx.usable(e, abs)) abs else null;
        }
        // Not to be inserted, nor remembered as seen.
        if (keep_out) return null;
        const size = f.name.len +| f.value.len +| entry_overhead;
        if (size > t.capacity - t.capacity / 4) return null;
        // While there is room, insert on first sight; once entries would have
        // to go, only a field seen before.
        const hash = hashPair(hashName(f.name), f.value);
        if (size > t.capacity - t.size and std.mem.findScalar(u64, &e.history, hash) == null) {
            e.history[e.history_at] = hash;
            e.history_at = (e.history_at + 1) % history_len;
            return null;
        }
        const abs = try e.tryInsert(f, ctx.limit(e), instructions, &ctx.credit) orelse return null;
        return if (ctx.usable(e, abs)) abs else null;
    }

    fn literal(
        e: *Encoder,
        ctx: *Ctx,
        f: Field,
        sensitive: bool,
        name_static: ?u8,
        section: *std.ArrayList(u8),
    ) Allocator.Error!void {
        const value_mode: wire.HuffmanMode = if (sensitive) .never else e.options.huffman;
        if (name_static) |idx| {
            try wire.appendInt(e.gpa, section, if (sensitive) 0x70 else 0x50, 4, idx);
        } else if (e.usableName(ctx, f.name)) |abs| {
            ctx.use(abs);
            if (abs < ctx.base) {
                try wire.appendInt(e.gpa, section, if (sensitive) 0x60 else 0x40, 4, ctx.base - 1 - abs);
            } else {
                try wire.appendInt(e.gpa, section, if (sensitive) 0x08 else 0x00, 3, abs - ctx.base);
            }
        } else {
            try wire.appendString(e.gpa, section, if (sensitive) 0x30 else 0x20, 3, f.name, e.options.huffman);
        }
        try wire.appendString(e.gpa, section, 0x00, 7, f.value, value_mode);
    }

    /// An entry whose name can be referenced, if any.
    fn usableName(e: *const Encoder, ctx: *const Ctx, name: []const u8) ?u64 {
        if (!ctx.tracking) return null;
        const abs = e.findName(name) orelse return null;
        return if (ctx.usable(e, abs)) abs else null;
    }
};

test "static names are found, and nothing that resembles one" {
    const testing = std.testing;
    for (static_table, 0..) |e, i| {
        const run = staticName(e.name).?;
        try testing.expect(std.mem.findScalar(u8, run, @intCast(i)) != null);
        for (run) |j| try testing.expectEqualStrings(e.name, static_table[j].name);
        var buf: [64]u8 = undefined;
        const name = buf[0..e.name.len];
        @memcpy(name, e.name);
        name[0] ^= 0x20; // same length and last octets, so the same slot
        try testing.expectEqual(null, staticName(name));
        try testing.expectEqual(null, staticName(e.name[0 .. e.name.len - 1]));
    }
    for ([_][]const u8{ "", "a", "ab", "xx-unknown" }) |name| try testing.expectEqual(null, staticName(name));
}
