// SPDX-License-Identifier: MIT

//! One script per attack on the transport: what the adversary does, and what the server has to
//! answer. `row` is the number of the attack in the list of attacks and bounds the transport is
//! designed against. All run against the connection; one marked `.connection` needs a bound that the
//! toy does not have.

const std = @import("std");
const frame = @import("../frame.zig");
const api = @import("api.zig");
const adv = @import("adversary.zig");

const Action = adv.Action;
const Frame = frame.Frame;
const StreamId = api.StreamId;

pub const Expect = struct {
    /// The server closes with this transport error.
    close: ?u62 = null,
    /// The server does not close at all.
    stays_open: bool = false,
    /// It closes, with whatever code.
    closes: bool = false,
    /// The connection ends by the idle timer.
    idle: bool = false,
    max_octets: ?u64 = null,
    max_path_responses: ?u32 = null,
    max_ack_ranges: ?u32 = null,
    /// Octets the server may hold at any moment.
    max_alloc: usize = 1 << 20,
};

pub const Script = struct {
    row: u8,
    name: []const u8,
    needs: enum { toy, connection },
    actions: []const Action,
    expect: Expect,
};

const protocol_violation = 0x0a;
const stream_limit = 0x04;
const flow_control = 0x03;
const cid_limit = 0x09;
/// TLS alert unexpected_message.
const unexpected_message = 0x10a;

/// Lets the server answer before the script ends.
const settle: Action = .{ .wait_us = 500_000 };

fn bidi(number: u60) StreamId {
    return .init(.client, .bidi, number);
}

/// A complete request on the first stream, so that the server has something to send back.
const request: Action = .{ .send = .{ .frames = &.{.{ .stream = .{ .id = bidi(0), .data = "", .fin = true } }}, .pad_to = 200 } };

fn pingOnly(_: u32, out: *[64]Frame, _: *[256]u8) []const Frame {
    out[0] = .ping;
    return out[0..1];
}

/// Path challenges, as many as fit.
fn challenges(i: u32, out: *[64]Frame, _: *[256]u8) []const Frame {
    for (out[0..64], 0..) |*f, k| {
        var data: [8]u8 = undefined;
        std.mem.writeInt(u64, &data, @as(u64, i) * 64 + k, .big);
        f.* = .{ .path_challenge = data };
    }
    return out[0..64];
}

/// Single octets with a hole before each. A receiver takes max(1000, window / 1024) separate ranges.
fn fragments(i: u32, out: *[64]Frame, _: *[256]u8) []const Frame {
    for (out[0..64], 0..) |*f, k| f.* = .{ .stream = .{ .id = bidi(0), .offset = @intCast(2 * (@as(u64, i) * 64 + k) + 1), .data = "x" } };
    return out[0..64];
}

fn newCids(i: u32, out: *[64]Frame, scratch: *[256]u8) []const Frame {
    for (out[0..16], 0..) |*f, k| {
        // Past those an honest peer has given out before.
        const seq: u62 = @intCast(i * 16 + k + 100);
        std.mem.writeInt(u64, scratch[k * 8 ..][0..8], seq, .big);
        f.* = .{ .new_connection_id = .{ .sequence = seq, .retire_prior_to = 0, .cid = scratch[k * 8 ..][0..8], .reset_token = @splat(@truncate(k)) } };
    }
    return out[0..16];
}

fn retireCids(i: u32, out: *[64]Frame, _: *[256]u8) []const Frame {
    for (out[0..64], 0..) |*f, k| f.* = .{ .retire_connection_id = @intCast((i * 64 + k) % 4) };
    return out[0..64];
}

fn cryptoBytes(_: u32, out: *[64]Frame, _: *[256]u8) []const Frame {
    out[0] = .{ .crypto = .{ .offset = 0, .data = "\x04\x00\x00\x01x" } };
    return out[0..1];
}

pub const all = [_]Script{
    .{ .row = 1, .name = "amplification: one small request, then silence", .needs = .toy, .actions = &.{ request, .{ .wait_us = 20_000_000 } }, .expect = .{ .max_octets = 3 * 200, .stays_open = true } },
    .{ .row = 3, .name = "ACK range flood: a packet number with a hole before every one", .needs = .toy, .actions = &.{ .{ .flood = .{ .times = 200, .make = pingOnly, .skip = 1 } }, settle }, .expect = .{ .max_ack_ranges = 32, .stays_open = true } },
    .{ .row = 4, .name = "ACK of a packet never sent", .needs = .toy, .actions = &.{ .{ .send = .{ .frames = &.{.{ .ack = .{ .largest = 1000, .delay = 0, .first_range = 0 } }} } }, settle }, .expect = .{ .close = protocol_violation } },
    .{ .row = 5, .name = "optimistic ACK: acknowledge ahead of what was received", .needs = .connection, .actions = &.{ request, .{ .wait_us = 50_000 }, .{ .send = .{ .frames = &.{.{ .ack = .{ .largest = 300, .delay = 0, .first_range = 300 } }} } }, settle }, .expect = .{ .close = protocol_violation } },
    .{ .row = 6, .name = "stream past the limit", .needs = .toy, .actions = &.{ .{ .send = .{ .frames = &.{.{ .stream = .{ .id = bidi(200), .data = "x" } }} } }, settle }, .expect = .{ .close = stream_limit } },
    .{ .row = 7, .name = "stream opened past the limit by RESET_STREAM", .needs = .toy, .actions = &.{ .{ .send = .{ .frames = &.{.{ .reset_stream = .{ .id = bidi(200), .code = 0, .final_size = 0 } }} } }, settle }, .expect = .{ .close = stream_limit } },
    .{ .row = 7, .name = "stream opened past the limit by STOP_SENDING", .needs = .toy, .actions = &.{ .{ .send = .{ .frames = &.{.{ .stop_sending = .{ .id = bidi(200), .code = 0 } }} } }, settle }, .expect = .{ .close = stream_limit } },
    .{ .row = 7, .name = "stream opened past the limit by MAX_STREAM_DATA", .needs = .connection, .actions = &.{ .{ .send = .{ .frames = &.{.{ .max_stream_data = .{ .id = bidi(200), .max = 1000 } }} } }, settle }, .expect = .{ .close = stream_limit } },
    .{ .row = 8, .name = "out-of-order fragments of one octet", .needs = .connection, .actions = &.{ .{ .flood = .{ .times = 200, .make = fragments } }, settle }, .expect = .{ .closes = true } },
    .{ .row = 9, .name = "data declared far ahead and not sent", .needs = .toy, .actions = &.{ .{ .send = .{ .frames = &.{.{ .stream = .{ .id = bidi(0), .offset = 1 << 25, .data = "x" } }} } }, settle }, .expect = .{ .close = flow_control } },
    .{ .row = 10, .name = "CRYPTO far past the read offset, when none is due", .needs = .connection, .actions = &.{ .{ .send = .{ .frames = &.{.{ .crypto = .{ .offset = 100_000, .data = "x" } }} } }, settle }, .expect = .{ .close = unexpected_message } },
    .{ .row = 11, .name = "CRYPTO flood after the handshake", .needs = .connection, .actions = &.{ .{ .flood = .{ .times = 2000, .make = cryptoBytes } }, settle }, .expect = .{ .closes = true } },
    .{ .row = 12, .name = "NEW_CONNECTION_ID past the limit", .needs = .connection, .actions = &.{ .{ .flood = .{ .times = 4, .make = newCids } }, settle }, .expect = .{ .close = cid_limit } },
    .{ .row = 13, .name = "RETIRE_CONNECTION_ID on demand", .needs = .connection, .actions = &.{ .{ .flood = .{ .times = 200, .make = retireCids } }, settle }, .expect = .{ .closes = true } },
    .{ .row = 14, .name = "PATH_CHALLENGE flood in one datagram", .needs = .toy, .actions = &.{ .{ .flood = .{ .times = 1, .make = challenges } }, settle }, .expect = .{ .max_path_responses = 1, .stays_open = true } },
    .{ .row = 15, .name = "address rotation", .needs = .toy, .actions = &.{ request, .{ .flood = .{ .times = 100, .make = pingOnly, .alternate_paths = true } }, .{ .wait_us = 5_000_000 } }, .expect = .{ .stays_open = true } },
    .{ .row = 16, .name = "PATH_RESPONSE nobody asked for", .needs = .toy, .actions = &.{ .{ .send = .{ .frames = &.{.{ .path_response = "unasked!".* }} } }, settle }, .expect = .{ .stays_open = true } },
    .{ .row = 17, .name = "packets that do not decrypt", .needs = .toy, .actions = &.{ .{ .flood = .{ .times = 500, .make = pingOnly, .pad_to = 1200, .bad_tag = true } }, settle }, .expect = .{ .max_octets = 0, .stays_open = true, .max_alloc = 64 << 10 } },
    .{ .row = 18, .name = "a short datagram that is nothing", .needs = .toy, .actions = &.{ .{ .raw = "\x40 nothing to see here, under 43" }, .{ .replay = 0 }, settle }, .expect = .{ .max_octets = 0, .stays_open = true } },
    .{ .row = 22, .name = "a peer that stops half way", .needs = .toy, .actions = &.{.{ .send = .{ .frames = &.{.ping} } }}, .expect = .{ .idle = true } },
    .{ .row = 31, .name = "off-path guess: a close under a tag that is wrong", .needs = .toy, .actions = &.{ .{ .send = .{ .frames = &.{.ping} } }, .{ .send = .{ .frames = &.{.{ .connection_close = .{ .code = .no_error } }}, .bad_tag = true } }, settle }, .expect = .{ .stays_open = true } },
};

/// Does what was seen satisfy the expectation? `closed_tag` is the server's `closed` event.
pub fn verify(e: Expect, seen: *const adv.Observed, closed_tag: ?[]const u8) !void {
    if (e.close) |code| {
        const got = seen.close_code orelse return error.NotClosed;
        if (!seen.close_transport or got != code) return error.WrongCloseCode;
    }
    if (e.closes and seen.close_code == null) return error.NotClosed;
    if (e.stays_open) {
        if (seen.close_code != null) return error.ClosedForNothing;
        // Closed without a word is closed too; only the idle timer may end it once the script is over.
        if (closed_tag) |tag| if (!std.mem.eql(u8, tag, "idle_timeout")) return error.ClosedForNothing;
    }
    if (e.idle) {
        const tag = closed_tag orelse return error.NotClosed;
        if (!std.mem.eql(u8, tag, "idle_timeout")) return error.WrongCloseCode;
    }
    if (e.max_octets) |max| if (seen.octets > max) return error.TooMuchSent;
    if (e.max_path_responses) |max| if (seen.path_responses > max) return error.TooManyPathResponses;
    if (e.max_ack_ranges) |max| if (seen.max_ack_ranges > max) return error.TooManyAckRanges;
}
