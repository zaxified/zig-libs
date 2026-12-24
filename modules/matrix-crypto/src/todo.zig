// SPDX-License-Identifier: MIT

//! Questions for the server that stay open until it answers them: whose
//! devices to ask for (table `dirty`), which devices need an Olm session (table
//! `claims`) and which room keys go to the backup (table `backup`). What has to be
//! asked is in the store; which request asks for it is in memory only, so after a
//! restart it is asked again.

const std = @import("std");
const keyedhash = @import("keyedhash");
const machine = @import("machine.zig");
const record = @import("record.zig");
const request = @import("request.zig");
const store = @import("store.zig");
const txn = @import("txn.zig");

const Allocator = std.mem.Allocator;
const Machine = machine.Machine;
const Txn = txn.Txn;

/// Users, or devices, in one request.
pub const max_per_request = 250;
/// What the server had no answer for is asked again after this, then after
/// twice as long, up to the second number.
pub const min_retry_ms = 15 * 1000;
pub const max_retry_ms = 15 * 60 * 1000;

pub const Todo = struct {
    pub const version = 1;
    /// The generation that set it: an answer to a question asked before that
    /// does not count.
    since: u64,
    /// Times the server had no answer.
    failures: u8 = 0,
    retry_at_ms: i64 = std.math.minInt(i64),
    /// `claims`: the device could not be understood, tell it about the new session.
    unwedge: bool = false,

    pub fn due(d: Todo, now_ms: i64) bool {
        // Further away than the longest wait: the clock was set back.
        return now_ms >= d.retry_at_ms or d.retry_at_ms -| now_ms > max_retry_ms;
    }
};

/// A request that was handed out and not answered yet.
pub const Pending = struct {
    id: request.RequestId,
    table: store.Table,
    items: []const Item,

    pub const Item = struct { key: []const u8, since: u64 };

    fn deinit(p: Pending, gpa: Allocator) void {
        for (p.items) |i| gpa.free(i.key);
        gpa.free(p.items);
    }
};

pub const List = std.ArrayList(Pending);

pub fn deinit(m: *Machine) void {
    for (m.pending.items) |p| p.deinit(m.gpa);
    m.pending.deinit(m.gpa);
}

pub fn find(m: *const Machine, id: *const request.RequestId) ?usize {
    for (m.pending.items, 0..) |p, i| if (std.mem.eql(u8, &p.id, id)) return i;
    return null;
}

pub fn forget(m: *Machine, index: usize) void {
    m.pending.orderedRemove(index).deinit(m.gpa);
}

/// Ask for `key` now, whatever was asked before.
pub fn mark(t: *Txn, table: store.Table, key: []const u8, unwedge: bool) Allocator.Error!void {
    try t.put(table, key, Todo{ .since = t.m.generation + 1, .unwedge = unwedge });
}

/// Ask for `key`, also when an answer is on its way, which may be too old. Unlike
/// `mark` it waits as long as the failures before it say: it is for what others can cause.
pub fn remind(t: *Txn, table: store.Table, key: []const u8) txn.Error!void {
    var d = try t.get(Todo, table, key) orelse return mark(t, table, key, false);
    d.since = t.m.generation + 1;
    try t.put(table, key, d);
}

/// The server answered `item`, or (`ok` false) had nothing usable for it.
pub fn answered(t: *Txn, now_ms: i64, table: store.Table, item: Pending.Item, ok: bool) txn.Error!void {
    var d = try t.get(Todo, table, item.key) orelse return; // no longer wanted
    if (d.since != item.since) return; // changed while we asked
    if (ok) return t.delete(table, item.key);
    const wait: i64 = @min(max_retry_ms, @as(i64, min_retry_ms) << @min(d.failures, 10));
    d.retry_at_ms = now_ms +| wait;
    d.failures +|= 1;
    try t.put(table, item.key, d);
}

/// Make requests for what is due in `table` and in no request yet.
pub fn collect(arena: Allocator, io: std.Io, now_ms: i64, m: *Machine, table: store.Table) txn.Error!void {
    var after: ?[]const u8 = null;
    var pending: keyedhash.StringArrayMap(void) = .empty;
    for (m.pending.items) |p| if (p.table == table) for (p.items) |i| try pending.put(arena, i.key, {});
    while (true) {
        const page = try m.store.scan(arena, table, "", after, max_per_request);
        var due: std.ArrayList(Pending.Item) = .empty;
        for (page) |e| {
            const d = try record.decode(Todo, arena, e.value);
            if (!d.due(now_ms) or pending.contains(e.key)) continue;
            try due.append(arena, .{ .key = e.key, .since = d.since });
        }
        if (due.items.len != 0) try add(m, machine.newId(io), table, due.items);
        if (page.len < max_per_request) return;
        after = page[page.len - 1].key;
    }
}

/// The request for up to `max` entries of `table` that were not answered yet. There
/// is one at a time; null when nothing is left.
pub fn first(arena: Allocator, io: std.Io, m: *Machine, table: store.Table, max: usize) txn.Error!?*const Pending {
    for (m.pending.items) |*p| if (p.table == table) return p;
    const page = try m.store.scan(arena, table, "", null, max);
    if (page.len == 0) return null;
    const items = try arena.alloc(Pending.Item, page.len);
    for (items, page) |*i, e| i.* = .{ .key = e.key, .since = (try record.decode(Todo, arena, e.value)).since };
    try add(m, machine.newId(io), table, items);
    return &m.pending.items[m.pending.items.len - 1];
}

fn add(m: *Machine, id: request.RequestId, table: store.Table, due: []const Pending.Item) Allocator.Error!void {
    const gpa = m.gpa;
    const items = try gpa.alloc(Pending.Item, due.len);
    var n: usize = 0;
    errdefer {
        for (items[0..n]) |i| gpa.free(i.key);
        gpa.free(items);
    }
    for (due) |d| {
        items[n] = .{ .key = try gpa.dupe(u8, d.key), .since = d.since };
        n += 1;
    }
    try m.pending.append(gpa, .{ .id = id, .table = table, .items = items });
}
