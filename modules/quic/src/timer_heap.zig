// SPDX-License-Identifier: MIT

//! The deadlines of all connections: a heap with four children a node, over slot numbers, with the
//! place of each slot beside it so that a deadline can be moved or taken out. Exact: nobody is woken
//! early. Made for a number of slots once, nothing here fails afterwards.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Instant = @import("types.zig").Instant;

pub const TimerHeap = struct {
    items: []Item,
    len: usize = 0,
    /// By slot: where in `items`, `none` when it waits for nothing.
    places: []u32,

    pub const Item = struct { at: Instant, slot: u32 };
    const none = std.math.maxInt(u32);
    const children = 4;

    pub fn init(gpa: Allocator, slots: u32) error{OutOfMemory}!TimerHeap {
        const items = try gpa.alloc(Item, slots);
        errdefer gpa.free(items);
        const places = try gpa.alloc(u32, slots);
        @memset(places, none);
        return .{ .items = items, .places = places };
    }

    pub fn deinit(h: *TimerHeap, gpa: Allocator) void {
        gpa.free(h.items);
        gpa.free(h.places);
        h.* = undefined;
    }

    pub fn first(h: *const TimerHeap) ?Item {
        return if (h.len == 0) null else h.items[0];
    }

    /// `slot` waits for `at`, whatever it waited for before.
    pub fn set(h: *TimerHeap, slot: u32, at: Instant) void {
        var i: usize = h.places[slot];
        if (i == none) {
            i = h.len;
            h.len += 1;
        } else if (h.items[i].at == at) return;
        h.settle(i, .{ .at = at, .slot = slot });
    }

    pub fn remove(h: *TimerHeap, slot: u32) void {
        const i: usize = h.places[slot];
        if (i == none) return;
        h.places[slot] = none;
        h.len -= 1;
        if (i != h.len) h.settle(i, h.items[h.len]);
    }

    /// Puts `item` where it belongs, given that place `i` is free.
    fn settle(h: *TimerHeap, from: usize, item: Item) void {
        var i = from;
        while (i != 0) {
            const parent = (i - 1) / children;
            if (h.items[parent].at <= item.at) break;
            h.put(i, h.items[parent]);
            i = parent;
        }
        if (i == from) while (true) {
            const begin = children * i + 1;
            if (begin >= h.len) break;
            var least = begin;
            for (begin + 1..@min(begin + children, h.len)) |j| {
                if (h.items[j].at < h.items[least].at) least = j;
            }
            if (h.items[least].at >= item.at) break;
            h.put(i, h.items[least]);
            i = least;
        };
        h.put(i, item);
    }

    fn put(h: *TimerHeap, i: usize, item: Item) void {
        h.items[i] = item;
        h.places[item.slot] = @intCast(i);
    }
};
