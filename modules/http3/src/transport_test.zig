// SPDX-License-Identifier: MIT

//! The contract checks types: right ones pass, each wrong one is named.

const std = @import("std");
const testing = std.testing;
const transport = @import("transport.zig");
const StreamId = transport.StreamId;
const Dir = transport.Dir;
const contractError = transport.contractError;

const all_caps: transport.Caps = .{ .borrowed_write = true, .priorities = true, .per_stream_backpressure = true, .wide_error_codes = true };
const no_caps: transport.Caps = .{ .borrowed_write = false, .priorities = false, .per_stream_backpressure = false, .wide_error_codes = false };

fn Right(comptime Self: type) type {
    return struct {
        pub fn event(_: *Self) ?transport.Event {
            return null;
        }
        pub fn acceptStream(_: *Self, _: Dir) transport.AcceptError!?StreamId {
            return null;
        }
        pub fn openStream(_: *Self, _: Dir) transport.OpenError!StreamId {
            return error.StreamLimit;
        }
        pub fn peek(_: *const Self, _: StreamId) transport.ReadError!transport.Readable {
            return error.UnknownStream;
        }
        pub fn consume(_: *Self, _: StreamId, _: usize) void {}
        // The order of the names in a set does not matter.
        pub fn write(_: *Self, _: StreamId, _: []const u8) error{ OutOfMemory, Stopped, Finished, UnknownStream }!usize {
            return 0;
        }
        pub fn writeBorrowed(_: *Self, _: StreamId, _: []const u8, _: transport.Release) transport.WriteError!usize {
            return 0;
        }
        pub fn finish(_: *Self, _: StreamId) transport.FinishError!void {}
        pub fn reset(_: *Self, _: StreamId, _: u62) void {}
        pub fn stopSending(_: *Self, _: StreamId, _: u62) void {}
        pub fn setPriority(_: *Self, _: StreamId, _: transport.Priority) void {}
        pub fn close(_: *Self, _: u62, _: []const u8) void {}
        pub fn alpn(_: *const Self) []const u8 {
            return "";
        }
        pub fn peer(_: *const Self) ?transport.Address {
            return null;
        }
        pub fn earlyData(_: *const Self) bool {
            return false;
        }
        pub fn keepAlive(_: *Self, _: bool) void {}
    };
}

fn Picked(comptime Self: type, comptime name: []const u8, comptime wrong: []const u8, comptime Wrong: fn (type) type) type {
    return if (std.mem.eql(u8, name, wrong)) @TypeOf(Wrong(Self).f) else @TypeOf(@field(Right(Self), name));
}

fn pick(comptime Self: type, comptime name: []const u8, comptime wrong: []const u8, comptime Wrong: fn (type) type) Picked(Self, name, wrong, Wrong) {
    return if (comptime std.mem.eql(u8, name, wrong)) Wrong(Self).f else @field(Right(Self), name);
}

/// A right transport, but for the function `w`, which is `W(Self).f`.
fn With(comptime c: transport.Caps, comptime w: []const u8, comptime W: fn (type) type) type {
    return struct {
        const T = @This();
        pub const caps = c;
        pub const event = pick(T, "event", w, W);
        pub const acceptStream = pick(T, "acceptStream", w, W);
        pub const openStream = pick(T, "openStream", w, W);
        pub const peek = pick(T, "peek", w, W);
        pub const consume = pick(T, "consume", w, W);
        pub const write = pick(T, "write", w, W);
        pub const writeBorrowed = pick(T, "writeBorrowed", w, W);
        pub const finish = pick(T, "finish", w, W);
        pub const reset = pick(T, "reset", w, W);
        pub const stopSending = pick(T, "stopSending", w, W);
        pub const setPriority = pick(T, "setPriority", w, W);
        pub const close = pick(T, "close", w, W);
        pub const alpn = pick(T, "alpn", w, W);
        pub const peer = pick(T, "peer", w, W);
        pub const earlyData = pick(T, "earlyData", w, W);
        pub const keepAlive = pick(T, "keepAlive", w, W);
    };
}

const names = [_][]const u8{ "event", "acceptStream", "openStream", "peek", "consume", "write", "writeBorrowed", "finish", "reset", "stopSending", "setPriority", "close", "alpn", "peer", "earlyData", "keepAlive" };

fn NotAFunction(comptime _: type) type {
    return struct {
        pub const f: u8 = 1;
    };
}

fn expectError(comptime T: type, comptime end: []const u8) !void {
    const message = comptime contractError(T) orelse return error.Accepted;
    if (!std.mem.endsWith(u8, message, end)) {
        std.debug.print("got: {s}\nwanted the end: {s}\n", .{ message, end });
        return error.WrongMessage;
    }
}

test "a type with every declaration meets the contract" {
    const Whole = With(all_caps, "", NotAFunction);
    try testing.expectEqual(@as(?[]const u8, null), comptime contractError(Whole));
    transport.assertTransport(Whole);
    var t: Whole = .{};
    try testing.expectEqual(@as(?transport.Event, null), t.event());
}

test "each function is asked for by name" {
    @setEvalBranchQuota(20_000);
    inline for (names) |name| {
        try expectError(With(all_caps, name, NotAFunction), "." ++ name ++ " is not a function");
    }
}

test "writeBorrowed is asked for only with its cap" {
    try testing.expectEqual(@as(?[]const u8, null), comptime contractError(With(no_caps, "writeBorrowed", NotAFunction)));
}

test "sendProgress is asked for with its cap" {
    const caps = comptime blk: {
        var c = all_caps;
        c.send_progress = true;
        break :blk c;
    };
    try expectError(With(caps, "", NotAFunction), ".sendProgress");
}

test "missing declarations, and types that are no transport" {
    try expectError(u32, "u32 is not a struct");
    try expectError(struct {}, " has no `pub const caps: Caps`");
    try expectError(struct {
        pub const caps = .{ .borrowed_write = false };
    }, ".caps is not a `Caps`");
    const Empty = struct {
        pub const caps = no_caps;
    };
    try expectError(Empty, ".event");
    try testing.expect(std.mem.startsWith(u8, comptime contractError(Empty).?, "no `pub fn` "));
    // Not public is missing.
    try expectError(struct {
        pub const caps = no_caps;
        fn event(_: *@This()) ?transport.Event {
            return null;
        }
    }, ".event");
}

test "a wrong signature is named with what is wanted" {
    try expectError(With(all_caps, "consume", struct {
        fn W(comptime Self: type) type {
            return struct {
                pub fn f(_: *Self, _: StreamId) void {}
            };
        }
    }.W), ".consume does not take self and 2 arguments");
    try expectError(With(all_caps, "consume", struct {
        fn W(comptime Self: type) type {
            return struct {
                pub fn f(_: *Self, _: StreamId, _: u32) void {}
            };
        }
    }.W), ".consume: argument 2 is not `usize`");
    try expectError(With(all_caps, "reset", struct {
        fn W(comptime Self: type) type {
            return struct {
                pub fn f(_: *Self, _: u62, _: u62) void {}
            };
        }
    }.W), ".reset: argument 1 is not `types.StreamId`");
    try expectError(With(all_caps, "earlyData", struct {
        fn W(comptime Self: type) type {
            return struct {
                pub fn f(_: Self) bool {
                    return false;
                }
            };
        }
    }.W), ".earlyData does not take a pointer to its own type first");
    try expectError(With(all_caps, "earlyData", struct {
        fn W(comptime _: type) type {
            return struct {
                pub fn f(_: anytype) bool {
                    return false;
                }
            };
        }
    }.W), ".earlyData does not take a pointer to its own type first");
    // An error set with a member more, or an inferred one, would not fit the session's `switch`.
    const Extra = With(all_caps, "peek", struct {
        fn W(comptime Self: type) type {
            return struct {
                pub fn f(_: *Self, _: StreamId) error{ UnknownStream, Reset, Closed }!transport.Readable {
                    return error.Closed;
                }
            };
        }
    }.W);
    const message = comptime contractError(Extra).?;
    try testing.expect(std.mem.find(u8, message, ".peek does not return `") != null);
    try testing.expect(std.mem.find(u8, message, "Readable`") != null);
    try expectError(With(all_caps, "peer", struct {
        fn W(comptime Self: type) type {
            return struct {
                pub fn f(_: *const Self) []const u8 {
                    return "";
                }
            };
        }
    }.W), "IpAddress`");
}

test "an error code that does not fit in 32 bits becomes H3_NO_ERROR" {
    try testing.expectEqual(@as(u62, 0x107), transport.fitCode(no_caps, 0x107));
    try testing.expectEqual(@as(u62, 0xffff_ffff), transport.fitCode(no_caps, 0xffff_ffff));
    try testing.expectEqual(@as(u62, 0x100), transport.fitCode(no_caps, 0x1_0000_0000));
    try testing.expectEqual(@as(u62, 0x100), transport.fitCode(no_caps, std.math.maxInt(u62)));
    try testing.expectEqual(@as(u62, std.math.maxInt(u62)), transport.fitCode(all_caps, std.math.maxInt(u62)));
}

test "no name of the contract speaks of how octets travel" {
    const banned = [_][]const u8{ "datagram", "packet", "timer", "timeout", "socket", "endpoint", "udp" };
    // HTTP datagrams (RFC 9297) are part of the contract: these names and no other.
    const allowed = [_][]const u8{ "datagrams", "DatagramError" };
    const Names = struct {
        fn check(comptime list: []const [:0]const u8) !void {
            inline for (list) |name| for (banned) |word| {
                const known = comptime for (allowed) |a| {
                    if (std.mem.eql(u8, name, a)) break true;
                } else false;
                if (known) continue;
                if (std.ascii.findIgnoreCase(name, word) != null) {
                    std.debug.print("{s}\n", .{name});
                    return error.NameOfTheLayerBelow;
                }
            };
        }
    };
    try Names.check(@typeInfo(transport).@"struct".decl_names);
    try Names.check(@typeInfo(transport.Caps).@"struct".field_names);
    try Names.check(@typeInfo(transport.Event).@"union".field_names);
    try Names.check(@typeInfo(transport.Closed).@"union".field_names);
    try Names.check(@typeInfo(Right(u8)).@"struct".decl_names);
}

test "of quic the contract uses plain values only" {
    const source = @embedFile("transport.zig");
    var at: usize = 0;
    var uses: usize = 0;
    while (std.mem.findPos(u8, source, at, "quic.")) |i| {
        at = i + "quic.".len;
        const allowed = [_][]const u8{ "StreamId;", "Side;", "Dir;", "Address;" };
        for (allowed) |a| {
            if (std.mem.startsWith(u8, source[at..], a)) break;
        } else return error.MoreThanPlainValues;
        uses += 1;
    }
    try testing.expectEqual(@as(usize, 4), uses);
}
