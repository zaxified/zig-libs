// SPDX-License-Identifier: MIT

//! Fuzz harness of the contract, run by testkit's driver under `HTTP3_FUZZ`: `http3-toy` draws a plan
//! (requests, cancels, refusals, early answers, slow and waiting readers, a close, early data, buffer
//! sizes) and runs the toy session over both transports. What becomes of every request must follow
//! from the plan, over both; nothing stands still, leaks or breaks the contract.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const toy = @import("toy.zig");
const expected = @import("toy_test.zig").expected;
const StreamsTransport = @import("streams_transport.zig").StreamsTransport;
const SocketModel = @import("socket_model.zig").SocketModel;
const driver = testkit.fuzz.driver;

const Label = enum {
    complete,
    cancelled,
    refused,
    given_up,
    aborted,
    closed_by_client,
    closed_by_server,
    read_after_close,
    write_short,
    open_refused,
    held,
    early_accepted,
    early_rejected,
    no_request,
};
var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

/// The connection's window in stream windows, at least. What a waiting stream leaves unread counts
/// against the connection's, so with 1 a standstill over our streams would be the plan's fault.
const least_windows = 3;

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    driver.hit(@tagName(l));
}

/// 0 to `most`, from one whole word: a ranged draw of `Smith` gives its minimum for nearly every input.
fn upTo(src: anytype, most: u32) u32 {
    return @intCast(src.value(u64) % (@as(u64, most) + 1));
}

fn oneOf(comptime E: type, src: anytype) E {
    const all = std.enums.values(E);
    return all[upTo(src, all.len - 1)];
}

pub fn fuzzToy(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var requests: [8]toy.Request = undefined;
    const n = upTo(src, requests.len);
    // One that waits needs every other to end, so all have to be open together.
    var waiting: ?usize = null;
    for (requests[0..n], 0..) |*r, i| {
        const most: u32 = if (upTo(src, 1) == 1) 9000 else 40;
        r.* = .{
            .size = upTo(src, most),
            .reply = upTo(src, most),
            .action = oneOf(@FieldType(toy.Request, "action"), src),
        };
        r.at = upTo(src, r.size + 4);
        switch (upTo(src, 5)) {
            0 => r.reader = .slow,
            1 => if (waiting == null and r.action == .answer) {
                r.reader = .waits;
                waiting = i;
            },
            else => {},
        }
    }
    // The server never hears of a request cancelled before its first octet.
    if (waiting != null) for (requests[0..n]) |*r| if (r.action == .cancel) {
        r.action = .answer;
    };
    var plan: toy.Plan = .{
        .requests = requests[0..n],
        .early_data = oneOf(@FieldType(toy.Plan, "early_data"), src),
        .handshake = 1 + upTo(src, 19),
        .hold = upTo(src, 10_000),
        .slice = 50 + upTo(src, 950),
        .stream_buffer = 256 + upTo(src, 3840),
        .max_streams_bidi = if (waiting != null) requests.len else @intCast(1 + upTo(src, requests.len - 1)),
        .luck = upTo(src, 7) != 0,
    };
    plan.connection_buffer = plan.stream_buffer * (least_windows + upTo(src, 2));
    if (upTo(src, 3) == 0) plan.close = .{
        .side = if (upTo(src, 1) == 1) .client else .server,
        .after = upTo(src, 60),
    };
    const seed = src.value(u64);

    inline for (.{ StreamsTransport, SocketModel }) |T| {
        const report = try toy.run(T, gpa, seed, plan);
        if (report.standstill) {
            std.debug.print("{s} seed {d}: {any}\n", .{ @typeName(T), seed, plan });
            return error.Standstill;
        }
        const closed = report.closed[0] != null;
        if (closed and plan.close == null) return error.ClosedForNoReason;
        for (plan.requests, report.outcomes[0..n]) |r, got| {
            const right = switch (got) {
                .aborted => blk: {
                    mark(.aborted);
                    break :blk closed;
                },
                .pending => closed,
                // Only what would not fit into the session's own memory, and only where it had to.
                .reset => |c| if (c == toy.code.excessive_load) blk: {
                    mark(.given_up);
                    break :blk r.reader == .waits and r.size + 4 > plan.hold and T == SocketModel;
                } else std.meta.eql(expected(r), got),
                else => std.meta.eql(expected(r), got),
            };
            if (!right) {
                std.debug.print("{s}: {any} ended {any}\n", .{ @typeName(T), r, got });
                return error.WrongOutcome;
            }
            switch (got) {
                .complete => mark(.complete),
                .cancelled => mark(.cancelled),
                .reset => |c| if (c == toy.code.rejected) mark(.refused),
                else => {},
            }
        }
        if (n == 0) mark(.no_request);
        if (closed) if (plan.close.?.side == .client) mark(.closed_by_client) else mark(.closed_by_server);
        if (report.read_after_close != 0) mark(.read_after_close);
        if (report.writes_short != 0) mark(.write_short);
        if (report.opens_refused != 0) mark(.open_refused);
        if (report.held != 0) mark(.held);
        if (report.early != 0) mark(.early_accepted);
        if (plan.early_data == .rejected) mark(.early_rejected);
    }
}

fn smithToy(_: void, smith: *testing.Smith) !void {
    try fuzzToy(testing.Smith, smith, testing.allocator);
}

test "fuzz: a plan over both transports" {
    try testing.fuzz({}, smithToy, .{});
}

test "fuzz driver: HTTP3_FUZZ (toy)" {
    try driver.run(fuzzToy, .{ .prefix = "HTTP3_FUZZ", .name = "http3-toy" });
}

test "fuzz harness: 400 seeds, reaches every outcome" {
    counts = @splat(0);
    for (0..400) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        fuzzToy(driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("http3-toy seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("never reached: {t}\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
