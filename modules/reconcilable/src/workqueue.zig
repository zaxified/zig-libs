// SPDX-License-Identifier: MIT
//! `RateLimitingQueue(Key)` — a standalone work queue shaped after the
//! documented behaviour of client-go's `workqueue` (the typed `Interface`,
//! `DelayingInterface` and `RateLimitingInterface`), for a caller that owns its
//! loop: no thread, no clock, no allocation after `init`.
//!
//! The mapping, call for call:
//!
//! | client-go                 | here                                  |
//! |---------------------------|---------------------------------------|
//! | `Add(item)`               | `add(key)`                            |
//! | `Get()` (blocks)          | `get(now)`: `.item`, `.empty`, `.shutdown` |
//! | `Done(item)`              | `done(key)`                           |
//! | `Len()`                   | `len()`                               |
//! | `AddAfter(item, d)`       | `addAfter(key, now, d)`               |
//! | `AddRateLimited(item)`    | `addRateLimited(key, now)`            |
//! | `Forget(item)`            | `forget(key)` (resets the failure count only) |
//! | `NumRequeues(item)`       | `numRequeues(key)`                    |
//! | `ShutDown()` / `ShuttingDown()` | `shutDown()` / `shuttingDown()` |
//!
//! Where the call needs the time, the caller passes it; `get(now)` first moves
//! every delayed key whose time has come into the queue, oldest deadline first.
//! `nextDue()` is the instant the caller should wake for.
//!
//! The ordering rules ported from the documented contract (and checked
//! against client-go's own behaviour, SPEC.md):
//!
//! - a key added while it is already queued is not queued twice;
//! - a key added while it is being processed is not handed out again until
//!   `done` is called for it, and is then queued at the tail;
//! - `done` for a key that was not re-added does nothing more;
//! - a delayed key that is delayed again keeps the earlier deadline;
//! - after `shutDown` nothing new is accepted, the keys already queued are
//!   still handed out, and then `get` says `.shutdown`.
//!
//! Unlike `WorkQueue(Key)` (the reconcile loop's queue), a key's pending delay
//! and its queued state are independent here, as in client-go: a key that is
//! added, processed and finished before its own delay ends comes back when the
//! delay ends.

const std = @import("std");
const types = @import("types.zig");

const Instant = types.Instant;
const nil: u32 = std.math.maxInt(u32);

pub const Options = struct {
    /// Most distinct keys tracked at once (queued, delayed, being processed,
    /// or holding a failure count). Everything is allocated in `init`.
    capacity: u32,
    /// `ItemExponentialFailureRateLimiter`'s base delay: the first
    /// `addRateLimited` of a key waits this long, every further one twice as
    /// long as the one before. client-go's controller default is 5 ms.
    base_delay_ns: u64 = 5 * std.time.ns_per_ms,
    /// ... up to this cap (client-go's controller default: 1000 s).
    max_delay_ns: u64 = 1000 * std.time.ns_per_s,
};

pub fn RateLimitingQueue(comptime Key: type) type {
    types.assertPlainKey(Key);

    return struct {
        const Self = @This();

        pub const GetResult = union(enum) {
            /// The key to process; call `done(key)` when finished.
            item: Key,
            /// Nothing is queued right now (client-go's `Get` would block).
            empty,
            /// Shut down and nothing is left to hand out.
            shutdown,
        };

        const Slot = struct {
            key: Key,
            /// The key must be processed (client-go's `dirty` set): true while
            /// queued, and while processing if it was added again meanwhile.
            dirty: bool,
            processing: bool,
            queued: bool,
            waiting: bool,
            prev: u32,
            next: u32,
            heap_pos: u32,
            due_at: Instant,
            seq: u64,
            /// The rate limiter's count for this key (`NumRequeues`).
            failures: u32,
            used: bool,
        };

        gpa: std.mem.Allocator,
        opts: Options,
        slots: []Slot,
        heap: []u32,
        index: std.AutoHashMapUnmanaged(Key, u32),
        free_head: u32,
        queue_head: u32,
        queue_tail: u32,
        queue_len: u32,
        heap_len: u32,
        tracked: u32,
        seq_counter: u64,
        shut_down: bool,

        pub fn init(gpa: std.mem.Allocator, opts: Options) !Self {
            std.debug.assert(opts.capacity >= 1);
            const slots = try gpa.alloc(Slot, opts.capacity);
            errdefer gpa.free(slots);
            const heap = try gpa.alloc(u32, opts.capacity);
            errdefer gpa.free(heap);
            var index: std.AutoHashMapUnmanaged(Key, u32) = .empty;
            errdefer index.deinit(gpa);
            try index.ensureTotalCapacity(gpa, opts.capacity);
            for (slots, 0..) |*s, i| {
                s.* = .{
                    .key = undefined,
                    .dirty = false,
                    .processing = false,
                    .queued = false,
                    .waiting = false,
                    .prev = nil,
                    .next = if (i + 1 < opts.capacity) @intCast(i + 1) else nil,
                    .heap_pos = nil,
                    .due_at = 0,
                    .seq = 0,
                    .failures = 0,
                    .used = false,
                };
            }
            return .{
                .gpa = gpa,
                .opts = opts,
                .slots = slots,
                .heap = heap,
                .index = index,
                .free_head = 0,
                .queue_head = nil,
                .queue_tail = nil,
                .queue_len = 0,
                .heap_len = 0,
                .tracked = 0,
                .seq_counter = 0,
                .shut_down = false,
            };
        }

        pub fn deinit(self: *Self) void {
            self.index.deinit(self.gpa);
            self.gpa.free(self.heap);
            self.gpa.free(self.slots);
            self.* = undefined;
        }

        // ── Interface ───────────────────────────────────────────────────────

        /// Mark `key` as needing processing. Ignored after `shutDown`.
        /// `error.AtCapacity` if `key` is new and `capacity` keys are tracked.
        pub fn add(self: *Self, key: Key) types.Error!void {
            if (self.shut_down) return;
            const idx = try self.slotFor(key);
            self.addSlot(idx);
        }

        /// The next key, or `.empty` / `.shutdown`. Delayed keys whose time
        /// has come (`<= now`) join the queue first. The key is "being
        /// processed" until `done(key)`.
        pub fn get(self: *Self, now: Instant) GetResult {
            _ = self.promoteDue(now);
            const idx = self.queue_head;
            if (idx == nil) return if (self.shut_down) .shutdown else .empty;
            self.queueRemove(idx);
            const s = &self.slots[idx];
            s.processing = true;
            s.dirty = false;
            return .{ .item = s.key };
        }

        /// The caller is finished with `key` (handed out by `get`). If it was
        /// added again meanwhile it is queued now, at the tail. Does nothing
        /// for a key that is not being processed (client-go would queue a
        /// second copy of a key that is merely queued; that is a misuse here,
        /// not a way to break the no-duplicates rule).
        pub fn done(self: *Self, key: Key) void {
            const idx = self.index.get(key) orelse return;
            const s = &self.slots[idx];
            if (!s.processing) return;
            s.processing = false;
            if (s.dirty) self.queuePush(idx) else self.release(idx);
        }

        /// Keys queued now (not delayed, not being processed).
        pub fn len(self: *const Self) u32 {
            return self.queue_len;
        }

        /// Keys waiting for their delay to end.
        pub fn delayed(self: *const Self) u32 {
            return self.heap_len;
        }

        /// `add(key)` once `delay_ns` has passed, counted from `now`. A key
        /// already waiting keeps the EARLIER of the two times; a delay of 0
        /// is `add`. Ignored after `shutDown`.
        pub fn addAfter(self: *Self, key: Key, now: Instant, delay_ns: u64) types.Error!void {
            if (self.shut_down) return;
            if (delay_ns == 0) return self.add(key);
            const idx = try self.slotFor(key);
            self.delaySlot(idx, now +| delay_ns);
        }

        /// `addAfter` by the key's exponential failure delay
        /// (`base_delay_ns * 2^numRequeues`, at most `max_delay_ns`); the
        /// key's failure count then grows by one, also when the delay is
        /// ignored because the key is already waiting for a sooner time.
        pub fn addRateLimited(self: *Self, key: Key, now: Instant) types.Error!void {
            const idx = try self.slotFor(key);
            const delay = self.backoff(self.slots[idx].failures);
            self.slots[idx].failures +|= 1;
            if (self.shut_down) {
                self.release(idx);
                return;
            }
            if (delay == 0) return self.addSlot(idx);
            self.delaySlot(idx, now +| delay);
        }

        /// Reset the key's failure count (`NumRequeues` is 0 again). The key's
        /// place in the queue is untouched. Call it when processing succeeded,
        /// so that a key holding only a failure count frees its slot.
        pub fn forget(self: *Self, key: Key) void {
            const idx = self.index.get(key) orelse return;
            self.slots[idx].failures = 0;
            self.release(idx);
        }

        pub fn numRequeues(self: *const Self, key: Key) u32 {
            const idx = self.index.get(key) orelse return 0;
            return self.slots[idx].failures;
        }

        /// Stop accepting keys. Keys already queued are still handed out;
        /// delayed keys are dropped (client-go's delaying loop ends the same
        /// way). Keys being processed finish normally.
        pub fn shutDown(self: *Self) void {
            if (self.shut_down) return;
            self.shut_down = true;
            while (self.heap_len > 0) {
                const idx = self.heap[0];
                self.heapRemove(idx);
                self.release(idx);
            }
        }

        pub fn shuttingDown(self: *const Self) bool {
            return self.shut_down;
        }

        /// Move every delayed key whose time has come to the queue's tail,
        /// earliest deadline first (`get` does this itself). Returns the count.
        pub fn promoteDue(self: *Self, now: Instant) u32 {
            var moved: u32 = 0;
            while (self.heap_len > 0) {
                const idx = self.heap[0];
                if (self.slots[idx].due_at > now) break;
                self.heapRemove(idx);
                self.addSlot(idx);
                moved += 1;
            }
            return moved;
        }

        /// The instant the next delayed key becomes ready, or null.
        pub fn nextDue(self: *const Self) ?Instant {
            if (self.heap_len == 0) return null;
            return self.slots[self.heap[0]].due_at;
        }

        /// Nanoseconds until the caller's loop should call `get` again:
        /// 0 if something is queued, the wait for the next delayed key, or
        /// null (sleep until an event).
        pub fn sleepFor(self: *const Self, now: Instant) ?u64 {
            if (self.queue_len > 0) return 0;
            const due = self.nextDue() orelse return null;
            return due -| now;
        }

        // ── internals ───────────────────────────────────────────────────────

        fn backoff(self: *const Self, failures: u32) u64 {
            const base = self.opts.base_delay_ns;
            const cap = self.opts.max_delay_ns;
            if (base == 0) return 0;
            if (failures >= 64) return cap;
            const shift: u6 = @intCast(failures);
            if (base > cap >> shift) return cap; // base * 2^failures > cap
            return base << shift;
        }

        fn slotFor(self: *Self, key: Key) types.Error!u32 {
            if (self.index.get(key)) |idx| return idx;
            if (self.free_head == nil) return types.Error.AtCapacity;
            const idx = self.free_head;
            const s = &self.slots[idx];
            self.free_head = s.next;
            s.* = .{
                .key = key,
                .dirty = false,
                .processing = false,
                .queued = false,
                .waiting = false,
                .prev = nil,
                .next = nil,
                .heap_pos = nil,
                .due_at = 0,
                .seq = 0,
                .failures = 0,
                .used = true,
            };
            self.index.putAssumeCapacityNoClobber(key, idx);
            self.tracked += 1;
            return idx;
        }

        /// Free the slot when nothing holds it any more.
        fn release(self: *Self, idx: u32) void {
            const s = &self.slots[idx];
            if (s.dirty or s.processing or s.queued or s.waiting or s.failures != 0) return;
            _ = self.index.remove(s.key);
            s.used = false;
            s.next = self.free_head;
            self.free_head = idx;
            self.tracked -= 1;
        }

        /// client-go's `Add` on a tracked slot.
        fn addSlot(self: *Self, idx: u32) void {
            const s = &self.slots[idx];
            if (s.dirty) return;
            s.dirty = true;
            if (s.processing) return;
            self.queuePush(idx);
        }

        /// client-go's `waitingForAdd` insert: the earlier time wins.
        fn delaySlot(self: *Self, idx: u32, due: Instant) void {
            const s = &self.slots[idx];
            if (s.waiting) {
                if (due < s.due_at) {
                    s.due_at = due;
                    s.seq = self.nextSeq();
                    self.siftDown(s.heap_pos);
                    self.siftUp(self.slots[idx].heap_pos);
                }
                return;
            }
            s.waiting = true;
            s.due_at = due;
            s.seq = self.nextSeq();
            const pos = self.heap_len;
            self.heap_len += 1;
            self.heapPlace(pos, idx);
            self.siftUp(pos);
        }

        fn nextSeq(self: *Self) u64 {
            self.seq_counter += 1;
            return self.seq_counter;
        }

        fn queuePush(self: *Self, idx: u32) void {
            const s = &self.slots[idx];
            s.queued = true;
            s.prev = self.queue_tail;
            s.next = nil;
            if (self.queue_tail == nil) self.queue_head = idx else self.slots[self.queue_tail].next = idx;
            self.queue_tail = idx;
            self.queue_len += 1;
        }

        fn queueRemove(self: *Self, idx: u32) void {
            const s = &self.slots[idx];
            std.debug.assert(s.queued);
            if (s.prev == nil) self.queue_head = s.next else self.slots[s.prev].next = s.next;
            if (s.next == nil) self.queue_tail = s.prev else self.slots[s.next].prev = s.prev;
            s.prev = nil;
            s.next = nil;
            s.queued = false;
            self.queue_len -= 1;
        }

        fn earlier(self: *const Self, a: u32, b: u32) bool {
            const sa = &self.slots[a];
            const sb = &self.slots[b];
            if (sa.due_at != sb.due_at) return sa.due_at < sb.due_at;
            return sa.seq < sb.seq;
        }

        fn heapPlace(self: *Self, pos: u32, idx: u32) void {
            self.heap[pos] = idx;
            self.slots[idx].heap_pos = pos;
        }

        fn heapRemove(self: *Self, idx: u32) void {
            const s = &self.slots[idx];
            std.debug.assert(s.waiting);
            const pos = s.heap_pos;
            s.waiting = false;
            s.heap_pos = nil;
            self.heap_len -= 1;
            if (pos == self.heap_len) return;
            const moved = self.heap[self.heap_len];
            self.heapPlace(pos, moved);
            self.siftDown(pos);
            self.siftUp(self.slots[moved].heap_pos);
        }

        fn siftUp(self: *Self, start: u32) void {
            var pos = start;
            const idx = self.heap[pos];
            while (pos > 0) {
                const parent = (pos - 1) / 2;
                const pidx = self.heap[parent];
                if (!self.earlier(idx, pidx)) break;
                self.heapPlace(pos, pidx);
                pos = parent;
            }
            self.heapPlace(pos, idx);
        }

        fn siftDown(self: *Self, start: u32) void {
            var pos = start;
            const idx = self.heap[pos];
            while (true) {
                const left = pos * 2 + 1;
                if (left >= self.heap_len) break;
                const right = left + 1;
                var best = left;
                if (right < self.heap_len and self.earlier(self.heap[right], self.heap[left])) best = right;
                const bidx = self.heap[best];
                if (!self.earlier(bidx, idx)) break;
                self.heapPlace(pos, bidx);
                pos = best;
            }
            self.heapPlace(pos, idx);
        }

        /// Structural checks for the tests.
        pub fn assertInvariants(self: *const Self) void {
            var q: u32 = 0;
            var w: u32 = 0;
            var t: u32 = 0;
            for (self.slots) |s| {
                if (!s.used) continue;
                t += 1;
                if (s.queued) {
                    q += 1;
                    std.debug.assert(s.dirty and !s.processing);
                }
                if (s.waiting) {
                    w += 1;
                    std.debug.assert(self.heap[s.heap_pos] == self.index.get(s.key).?);
                }
                std.debug.assert(s.dirty or s.processing or s.queued or s.waiting or s.failures != 0);
            }
            std.debug.assert(q == self.queue_len and w == self.heap_len and t == self.tracked);
        }
    };
}

// ── tests ───────────────────────────────────────────────────────────────────
//
// The scripted sequences below are the ones a small Go program printed against
// k8s.io/client-go v0.37.0 (`workqueue.NewTyped`, `NewTypedDelayingQueue`,
// `NewTypedItemExponentialFailureRateLimiter`); the expected values in the
// tests are those printed orders, not what this code returns. Go's real-time
// sleeps become instants passed to `get`.

const testing = std.testing;
const ms = std.time.ns_per_ms;

const Q = RateLimitingQueue(u8);

fn expectItem(q: *Q, now: Instant, want: u8) !void {
    const r = q.get(now);
    try testing.expect(r == .item);
    try testing.expectEqual(want, r.item);
}

fn expectEmpty(q: *Q, now: Instant) !void {
    try testing.expect(q.get(now) == .empty);
}

test "client-go order: dedup while queued" {
    var q = try Q.init(testing.allocator, .{ .capacity = 8 });
    defer q.deinit();
    try q.add('a');
    try q.add('b');
    try q.add('a');
    try q.add('c');
    try q.add('b');
    try testing.expectEqual(@as(u32, 3), q.len()); // Go: S1 len 3
    try expectItem(&q, 0, 'a');
    try expectItem(&q, 0, 'b');
    try expectItem(&q, 0, 'c');
    try expectEmpty(&q, 0);
    q.done('a');
    q.done('b');
    q.done('c');
    try testing.expectEqual(@as(u32, 0), q.len()); // Go: len 0 after Done
    q.assertInvariants();
}

test "client-go order: an add while processing is queued again on done" {
    var q = try Q.init(testing.allocator, .{ .capacity = 8 });
    defer q.deinit();
    try q.add('x');
    try expectItem(&q, 0, 'x');
    try q.add('x');
    try q.add('y');
    try q.add('x');
    try testing.expectEqual(@as(u32, 1), q.len()); // Go: only y is queued
    try expectItem(&q, 0, 'y');
    q.done('x');
    try testing.expectEqual(@as(u32, 1), q.len()); // Go: x is back
    try expectItem(&q, 0, 'x');
    try expectEmpty(&q, 0);
    q.done('y');
    q.done('x');
    try testing.expectEqual(@as(u32, 0), q.len()); // Go: S3 len 0, no further requeue
    q.assertInvariants();
}

test "client-go order: done requeues at the tail" {
    var q = try Q.init(testing.allocator, .{ .capacity = 8 });
    defer q.deinit();
    try q.add('p');
    try q.add('q');
    try expectItem(&q, 0, 'p');
    try q.add('p');
    try q.add('r');
    q.done('p');
    // Go: S4 prints q r p, then nothing.
    try expectItem(&q, 0, 'q');
    try expectItem(&q, 0, 'r');
    try expectItem(&q, 0, 'p');
    try expectEmpty(&q, 0);
}

test "client-go order: shutdown hands out what is queued, then says so" {
    var q = try Q.init(testing.allocator, .{ .capacity = 8 });
    defer q.deinit();
    try q.add(1);
    try q.add(2);
    q.shutDown();
    try q.add(3); // ignored
    try testing.expect(q.shuttingDown());
    try testing.expectEqual(@as(u32, 2), q.len()); // Go: S5 len 2 true
    try expectItem(&q, 0, 1);
    try expectItem(&q, 0, 2);
    try testing.expect(q.get(0) == .shutdown);
}

test "client-go rate limiter: 5 ms doubling, forget resets" {
    var q = try Q.init(testing.allocator, .{ .capacity = 4, .base_delay_ns = 5 * ms, .max_delay_ns = 1000 * ms });
    defer q.deinit();
    // Go: When = 5ms 10ms 20ms 40ms 80ms 160ms, NumRequeues 1..6.
    const want = [_]u64{ 5, 10, 20, 40, 80, 160 };
    var now: Instant = 0;
    for (want, 1..) |w, n| {
        try q.addRateLimited(7, now);
        try testing.expectEqual(@as(?Instant, now + w * ms), q.nextDue());
        try testing.expectEqual(@as(u32, @intCast(n)), q.numRequeues(7));
        now = q.nextDue().?;
        try expectItem(&q, now, 7);
        q.done(7);
    }
    q.forget(7);
    try testing.expectEqual(@as(u32, 0), q.numRequeues(7));
    try q.addRateLimited(7, now);
    try testing.expectEqual(@as(?Instant, now + 5 * ms), q.nextDue()); // Go: 5ms again, NumRequeues 1
    try testing.expectEqual(@as(u32, 1), q.numRequeues(7));
    q.assertInvariants();
}

test "client-go rate limiter: capped at the maximum" {
    var q = try Q.init(testing.allocator, .{ .capacity = 4, .base_delay_ns = std.time.ns_per_s, .max_delay_ns = 8 * std.time.ns_per_s });
    defer q.deinit();
    // Go: 1s 2s 4s 8s 8s 8s.
    const want = [_]u64{ 1, 2, 4, 8, 8, 8 };
    var now: Instant = 0;
    for (want) |w| {
        try q.addRateLimited(9, now);
        try testing.expectEqual(@as(?Instant, now + w * std.time.ns_per_s), q.nextDue());
        now = q.nextDue().?;
        try expectItem(&q, now, 9);
        q.done(9);
    }
}

test "client-go delaying queue: ready keys come out in deadline order" {
    var q = try Q.init(testing.allocator, .{ .capacity = 8 });
    defer q.deinit();
    try q.addAfter(1, 0, 120 * ms); // late
    try q.addAfter(2, 0, 30 * ms); // early
    try q.addAfter(3, 0, 70 * ms); // mid
    try q.addAfter(4, 0, 0); // now: an add
    try testing.expectEqual(@as(u32, 1), q.len());
    // Go: D1 prints now early mid late after 200 ms.
    try expectItem(&q, 200 * ms, 4);
    try expectItem(&q, 200 * ms, 2);
    try expectItem(&q, 200 * ms, 3);
    try expectItem(&q, 200 * ms, 1);
    try expectEmpty(&q, 200 * ms);
}

test "client-go delaying queue: a second delay keeps the earlier time, in either order" {
    var q = try Q.init(testing.allocator, .{ .capacity = 8 });
    defer q.deinit();
    // Go D2: 150 ms then 30 ms; the key is ready at 80 ms and never fires again.
    try q.addAfter(5, 0, 150 * ms);
    try q.addAfter(5, 0, 30 * ms);
    try expectEmpty(&q, 29 * ms);
    try expectItem(&q, 80 * ms, 5);
    q.done(5);
    try expectEmpty(&q, 230 * ms);
    // Go D3: 30 ms then 150 ms; the same.
    try q.addAfter(6, 300 * ms, 30 * ms);
    try q.addAfter(6, 300 * ms, 150 * ms);
    try expectItem(&q, 380 * ms, 6);
    q.done(6);
    try expectEmpty(&q, 530 * ms);
    q.assertInvariants();
}

test "client-go delaying queue: a delayed add fires even after the key was added and processed" {
    var q = try Q.init(testing.allocator, .{ .capacity = 8 });
    defer q.deinit();
    // Go D4: AddAfter(u, 60ms); Add(u); Get; Done; at 100 ms the key is queued again.
    try q.addAfter(8, 0, 60 * ms);
    try q.add(8);
    try expectItem(&q, 0, 8);
    q.done(8);
    try testing.expectEqual(@as(u32, 0), q.len());
    try expectItem(&q, 100 * ms, 8);
    q.done(8);
    try expectEmpty(&q, 200 * ms);
    q.assertInvariants();
}

test "a delayed key that comes due while it is processed is queued on done" {
    var q = try Q.init(testing.allocator, .{ .capacity = 8 });
    defer q.deinit();
    try q.add(1);
    try expectItem(&q, 0, 1);
    try q.addAfter(1, 0, 10 * ms);
    try expectEmpty(&q, 20 * ms); // due, but processing: marked, not queued
    try testing.expectEqual(@as(u32, 0), q.len());
    q.done(1);
    try testing.expectEqual(@as(u32, 1), q.len());
    try expectItem(&q, 20 * ms, 1);
}

test "shutdown drops the delayed keys; processing keys finish" {
    var q = try Q.init(testing.allocator, .{ .capacity = 4 });
    defer q.deinit();
    try q.add(1);
    try expectItem(&q, 0, 1);
    try q.addAfter(2, 0, 10 * ms);
    q.shutDown();
    try testing.expectEqual(@as(u32, 0), q.delayed());
    try q.addAfter(3, 0, 10 * ms); // ignored
    try testing.expect(q.get(100 * ms) == .shutdown);
    q.done(1);
    try testing.expectEqual(@as(u32, 0), q.tracked);
    q.assertInvariants();
}

test "capacity is a loud refusal, and slots are given back" {
    var q = try Q.init(testing.allocator, .{ .capacity = 2 });
    defer q.deinit();
    try q.add(1);
    try q.addAfter(2, 0, ms);
    try testing.expectError(error.AtCapacity, q.add(3));
    try testing.expectError(error.AtCapacity, q.addRateLimited(3, 0));
    try q.add(1); // a tracked key is never refused
    try expectItem(&q, 0, 1);
    q.done(1);
    try q.add(3);
    // A key that only holds a failure count holds its slot until forget.
    var q2 = try Q.init(testing.allocator, .{ .capacity = 1 });
    defer q2.deinit();
    try q2.addRateLimited(1, 0);
    try expectItem(&q2, 10 * ms, 1);
    q2.done(1);
    try testing.expectError(error.AtCapacity, q2.add(2));
    q2.forget(1);
    try q2.add(2);
}

test "done on a key that is not being processed does nothing" {
    var q = try Q.init(testing.allocator, .{ .capacity = 4 });
    defer q.deinit();
    q.done(1);
    try q.add(1);
    q.done(1); // queued, not processing: no second copy
    try testing.expectEqual(@as(u32, 1), q.len());
    try expectItem(&q, 0, 1);
    try expectEmpty(&q, 0);
}

test "sleepFor and nextDue" {
    var q = try Q.init(testing.allocator, .{ .capacity = 4 });
    defer q.deinit();
    try testing.expectEqual(@as(?u64, null), q.sleepFor(0));
    try q.addAfter(1, 100, 50);
    try testing.expectEqual(@as(?u64, 50), q.sleepFor(100));
    try testing.expectEqual(@as(?u64, 0), q.sleepFor(500));
    try q.add(2);
    try testing.expectEqual(@as(?u64, 0), q.sleepFor(100));
}

test "model: random add/get/done/delay sequences agree with a dirty/processing model" {
    // The contract as plain sets and a list (what the godoc describes), driven
    // by a fixed-seed PRNG; no timers here, delays are covered above.
    const keys = 6;
    var prng = std.Random.DefaultPrng.init(0x9e3779b9);
    const rnd = prng.random();
    var q = try Q.init(testing.allocator, .{ .capacity = keys });
    defer q.deinit();
    var dirty: [keys]bool = @splat(false);
    var processing: [keys]bool = @splat(false);
    var order: [64]u8 = undefined;
    var n: usize = 0; // model queue length
    for (0..4000) |_| {
        const k = rnd.uintLessThan(u8, keys);
        switch (rnd.uintLessThan(u8, 3)) {
            0 => {
                try q.add(k);
                if (!dirty[k]) {
                    dirty[k] = true;
                    if (!processing[k]) {
                        order[n] = k;
                        n += 1;
                    }
                }
            },
            1 => {
                const r = q.get(0);
                if (n == 0) {
                    try testing.expect(r == .empty);
                } else {
                    try testing.expectEqual(order[0], r.item);
                    const got = order[0];
                    std.mem.copyForwards(u8, order[0 .. n - 1], order[1..n]);
                    n -= 1;
                    processing[got] = true;
                    dirty[got] = false;
                }
            },
            else => {
                q.done(k);
                if (processing[k]) {
                    processing[k] = false;
                    if (dirty[k]) {
                        order[n] = k;
                        n += 1;
                    }
                }
            },
        }
        try testing.expectEqual(@as(u32, @intCast(n)), q.len());
        q.assertInvariants();
    }
}
