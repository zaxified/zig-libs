// SPDX-License-Identifier: MIT

//! The checked panics of the borrow seam: a `Fill` or a `Borrow` used against
//! its rule dies with a diagnosis instead of skewing the pin count. Each case
//! runs in a forked child, which has to end by a signal. A child that comes
//! back saying "all fine" means the check is gone.

const std = @import("std");
const keyedhash = @import("keyedhash");
const testing = std.testing;
const root = @import("root.zig");
const Cache = root.Cache;
const child = @import("sweep_sharded_test.zig");

const test_key: keyedhash.Key = .{ .bytes = "ramcache-testkey".* };

fn newCache(on_evict: ?root.OnEvictFn) Cache {
    return Cache.init(testing.allocator, .{ .hash_key = test_key, .max_bytes = 1 << 20, .max_entries = 64, .on_evict = on_evict });
}

fn commitTwiceBody() bool {
    var c = newCache(null);
    const f = c.reserve("r", 1, 0, 0, 0) orelse return false;
    f.bytes[0] = 1;
    _ = c.commit(f);
    _ = c.commit(f);
    return true;
}

test "commit of a Fill that was committed already dies with a diagnosis" {
    try testing.expectEqual(child.Outcome.signaled, try child.runChild(commitTwiceBody));
}

fn discardAfterCommitBody() bool {
    var c = newCache(null);
    const f = c.reserve("r", 1, 0, 0, 0) orelse return false;
    f.bytes[0] = 1;
    // The borrow is still out: the entry is live and somebody reads it.
    _ = c.commit(f);
    c.discard(f);
    return true;
}

test "discard of a Fill that was committed dies with a diagnosis" {
    try testing.expectEqual(child.Outcome.signaled, try child.runChild(discardAfterCommitBody));
}

var hook_cache: *Cache = undefined;
var hook_borrow: Cache.Borrow = undefined;

fn releasesInHook(_: ?*anyopaque, _: []const u8, _: []const u8, _: bool, _: root.EvictReason) void {
    hook_cache.release(hook_borrow);
}

fn lastReleaseInHookBody() bool {
    var c = newCache(releasesInHook);
    c.put("a", "1", 0, 0, 0);
    c.put("b", "2", 0, 0, 0);
    hook_borrow = c.pin("a", 0, 0) orelse return false;
    hook_cache = &c;
    // The hook runs in the middle of the removal and files "a" back into the queues.
    _ = c.remove("b");
    return true;
}

test "the last release of a borrow from inside on_evict dies with a diagnosis" {
    try testing.expectEqual(child.Outcome.signaled, try child.runChild(lastReleaseInHookBody));
}

fn forgedBorrowBody() bool {
    var c = newCache(null);
    const f = c.reserve("r", 4, 0, 0, 0) orelse return false;
    // Never committed: releasing it would file bytes nobody wrote as a value.
    c.release(.{ .bytes = f.bytes, .node = f.node });
    return true;
}

test "release of a Borrow made from a Fill that was never committed dies with a diagnosis" {
    try testing.expectEqual(child.Outcome.signaled, try child.runChild(forgedBorrowBody));
}

fn rightUseBody() bool {
    var c = newCache(null);
    defer c.deinit();
    const f = c.reserve("r", 1, 0, 0, 0) orelse return false;
    f.bytes[0] = 7;
    const b = c.commit(f);
    c.release(b);
    const g = c.reserve("s", 1, 0, 0, 0) orelse return false;
    c.discard(g);
    const v = c.get("r", 0, 0) orelse return false;
    return v[0] == 7 and c.get("s", 0, 0) == null;
}

test "the same calls in their right order come back: the cases above die of the misuse, not of the child" {
    try testing.expectEqual(child.Outcome.exited_ok, try child.runChild(rightUseBody));
}
