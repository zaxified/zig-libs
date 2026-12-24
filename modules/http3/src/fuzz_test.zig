// SPDX-License-Identifier: MIT

//! Fuzz harness of the contract, run by testkit's driver under `HTTP3_FUZZ`: `http3-toy` draws a plan
//! (requests of both sides, echoes, cancels, refusals, early answers, slow, waiting and stuck readers, a
//! close, early data, limits known late, buffer sizes) and runs the toy session over both transports. What becomes of every request must follow
//! from the plan, over both; nothing stands still, leaks or breaks the contract.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const toy = @import("toy.zig");
const checkReport = @import("toy_test.zig").checkReport;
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
    several_wait,
    echoed,
    echo_dropped,
    answer_dropped,
    stuck,
    asked_by_server,
    limits_late,
    delivered_then_closed,
    asker_stopped,
    answerer_stopped,
    early_accepted,
    early_rejected,
    no_request,
};
var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

/// The connection's window in stream windows, at least: one stream that is left unread must not use
/// up what the others need.
const least_windows = 2;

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
    var waiting: u32 = 0;
    for (requests[0..n]) |*r| {
        const most: u32 = if (upTo(src, 1) == 1) 9000 else 40;
        r.* = .{
            .from = if (upTo(src, 3) == 0) .server else .client,
            .size = upTo(src, most),
            .reply = upTo(src, most),
            .action = oneOf(@FieldType(toy.Request, "action"), src),
        };
        r.at = upTo(src, r.size + 4);
        switch (r.action) {
            .answer, .echo, .answer_early => if (upTo(src, 3) == 0) {
                r.drop_at = upTo(src, r.answerTotal() - 1);
            },
            .cancel, .refuse => {},
        }
        switch (upTo(src, 7)) {
            0 => r.reader = .stuck,
            1 => if (r.action != .echo) {
                r.reader = .slow;
            },
            2, 3 => if (r.action == .answer) {
                r.reader = .waits;
                waiting += 1;
            },
            else => {},
        }
    }
    var plan: toy.Plan = .{
        .requests = requests[0..n],
        .early_data = oneOf(@FieldType(toy.Plan, "early_data"), src),
        .handshake = 1 + upTo(src, 19),
        .hold = 1 + upTo(src, 10_000),
        .slice = 50 + upTo(src, 950),
        .stream_buffer = 256 + upTo(src, 3840),
        .patience = 5 + upTo(src, 30),
        // Those that wait need every other to end, so all have to be open together.
        .max_streams_bidi = if (waiting != 0) requests.len else @intCast(1 + upTo(src, requests.len - 1)),
        .luck = upTo(src, 7) != 0,
    };
    plan.limits_at_handshake = plan.early_data == .none and upTo(src, 3) == 0;
    plan.connection_buffer = plan.stream_buffer * (least_windows + upTo(src, 2));
    if (upTo(src, 3) == 0) plan.close = .{
        .side = if (upTo(src, 1) == 1) .client else .server,
        .after = upTo(src, 60),
    };
    const seed = src.value(u64);

    inline for (.{ StreamsTransport, SocketModel }) |T| {
        const report = try toy.run(T, gpa, seed, plan);
        checkReport(plan, &report) catch |err| {
            std.debug.print("{s} seed {d}\n", .{ @typeName(T), seed });
            return err;
        };
        const closed = report.closed[0] != null;
        for (plan.requests, 0..) |r, i| {
            switch (report.outcomes[i]) {
                .complete => {
                    mark(.complete);
                    if (r.action == .echo) mark(.echoed);
                },
                .cancelled => {
                    mark(.cancelled);
                    if (r.drop_at != null) if (r.action == .echo) mark(.echo_dropped) else mark(.answer_dropped);
                },
                .reset => |c| if (c == toy.code.rejected) mark(.refused) else if (r.reader == .stuck) mark(.stuck) else mark(.given_up),
                .aborted => mark(.aborted),
                .pending => {},
            }
            if (closed and report.delivered[i] and plan.close.?.side != r.from) mark(.delivered_then_closed);
            if (report.stops[@backingInt(r.from)][i] != null) mark(.asker_stopped);
            if (report.stops[1 - @as(usize, @backingInt(r.from))][i] != null) mark(.answerer_stopped);
            if (r.from == .server and report.outcomes[i] != .pending) mark(.asked_by_server);
        }
        if (waiting > 1 and report.held != 0) mark(.several_wait);
        if (plan.limits_at_handshake) mark(.limits_late);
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
