// SPDX-License-Identifier: MIT

//! Support for websocket's deterministic fuzz driver: the source
//! adapter `testing.fuzz` feeds the harness through, and reach labels. The
//! harness bodies and the driver tests live beside the corpora they share:
//! `handshake.zig` (`response`, `response-mutated`, `request`, `request-mutated`),
//! `frame.zig` (`frame`, `close`), `connection.zig` (`connection`) and
//! `deflate.zig` (`extensions`, `inflate`, `deflate-connection`), `conn.zig`
//! (`conn-direct`), `takeover_test.zig` (`takeover-roundtrip`, `takeover-hostile`). A
//! `-mutated` twin takes one corpus seed and flips a few octets, because
//! random octets never parse as an HTTP head.
//!
//! Driver: `WEBSOCKET_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver; `_MS`,
//! `_SEEDFILE`, `_INPUT`, `_ONLY` as documented there).

const std = @import("std");
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;

pub const Label = enum {
    response_unparsed,
    response_refused,
    response_verified,
    request_unparsed,
    request_refused,
    request_accepted,
    frame_refused,
    frame_need_more,
    frame_parsed,
    close_refused,
    close_decoded,
    conn_refused,
    conn_need_more,
    conn_event,
    ext_offer_accepted,
    ext_offer_declined,
    ext_response_accepted,
    ext_response_rejected,
    inflate_ok,
    inflate_too_large,
    inflate_invalid,
    deflate_conn_message,
    deflate_conn_refused,
    conn_direct_frame,
    conn_stream_ended,
    conn_stream_failed,
    takeover_plain_message,
    takeover_message_ok,
    takeover_too_large,
    takeover_poisoned_refused,
    takeover_hostile_refused,
    takeover_hostile_accepted,
};
var reach: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

pub fn mark(l: Label) void {
    reach[@backingInt(l)] += 1;
    switch (l) {
        inline else => |c| fuzz_driver.hit(@tagName(c)),
    }
}

pub fn resetReach() void {
    reach = @splat(0);
}

/// Reach before verdict: every listed label was seen since `resetReach`.
pub fn expectReached(labels: []const Label) !void {
    for (labels) |l| if (reach[@backingInt(l)] == 0) {
        std.debug.print("reach: label {t} never hit\n", .{l});
        return error.HarnessDoesNotReach;
    };
}

/// `testing.fuzz`'s source: the bytes come FIRST, in one `slice` draw, and
/// every choice is read from them by a cursor -- so each seed is its own input.
pub const ScriptSource = struct {
    cur: testkit.fuzz.Cursor,

    pub fn valueRangeAtMost(self: *ScriptSource, comptime T: type, at_least: T, at_most: T) T {
        return @intCast(self.cur.ranged(at_least, at_most));
    }
    pub fn value(self: *ScriptSource, comptime T: type) T {
        return switch (T) {
            bool => self.cur.byte() & 1 == 1,
            u8 => self.cur.byte(),
            u16 => self.cur.word(),
            else => @compileError("ScriptSource.value: unsupported type"),
        };
    }
    pub fn bytes(self: *ScriptSource, buf: []u8) void {
        for (buf) |*b| b.* = self.cur.byte();
    }
    pub fn index(self: *ScriptSource, len: usize) usize {
        return self.cur.ranged(0, @intCast(len - 1));
    }
    pub fn slice(self: *ScriptSource, buf: []u8) u32 {
        const left = self.cur.bytes.len -| self.cur.at;
        const n = @min(buf.len, left);
        @memcpy(buf[0..n], self.cur.bytes[self.cur.at..][0..n]);
        self.cur.at += n;
        return @intCast(n);
    }
};
