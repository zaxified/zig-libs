// SPDX-License-Identifier: MIT

//! Counting words of a text somebody else wrote: the table's keys are their
//! choice, so the table is hashed under a key they cannot know.

const std = @import("std");
const keyedhash = @import("keyedhash");

pub fn main(init: std.process.Init) !void {
    var gpa_state: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer if (gpa_state.deinit() != 0) @panic("leak");
    const gpa = gpa_state.allocator();

    const text = "to be or not to be";

    const key: keyedhash.Key = .random(init.io);
    var counts: std.HashMap([]const u8, u32, keyedhash.StringContext, std.hash_map.default_max_load_percentage) =
        .initContext(gpa, .{ .key = key });
    defer counts.deinit();

    var words = std.mem.tokenizeScalar(u8, text, ' ');
    while (words.next()) |word| {
        const slot = try counts.getOrPut(word);
        if (!slot.found_existing) slot.value_ptr.* = 0;
        slot.value_ptr.* += 1;
    }
    if (counts.get("be") != 2) return error.WrongCount;
}
