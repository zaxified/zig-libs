// SPDX-License-Identifier: MIT

//! Tests for controls and Simple Paged Results. Expected bytes derived by hand
//! from RFC 4511 §4.1.11 (Control, Controls), RFC 2696 §2 (realSearchControlValue)
//! and X.690; none produced by the code under test.
//! Control OID "1.2.840.113556.1.4.319" is 22 octets (0x16).

const std = @import("std");
const testing = std.testing;
const ldap = @import("root.zig");
const wire = ldap.wire;
const controls = ldap.controls;

fn hexLen(comptime s: []const u8) usize {
    @setEvalBranchQuota(100_000);
    var n: usize = 0;
    for (s) |c| {
        if (c != ' ' and c != '\n') n += 1;
    }
    return n / 2;
}

fn hx(comptime s: []const u8) *const [hexLen(s)]u8 {
    const holder = struct {
        const bytes = blk: {
            @setEvalBranchQuota(100_000);
            var out: [hexLen(s)]u8 = undefined;
            var i: usize = 0;
            var hi: ?u8 = null;
            for (s) |c| {
                if (c == ' ' or c == '\n') continue;
                const v = std.fmt.charToDigit(c, 16) catch unreachable;
                if (hi) |h| {
                    out[i] = h << 4 | v;
                    i += 1;
                    hi = null;
                } else hi = v;
            }
            break :blk out;
        };
    };
    return &holder.bytes;
}

const oid_hex = "31 2e 32 2e 38 34 30 2e 31 31 33 35 35 36 2e 31 2e 34 2e 33 31 39";
// control, size 100 (02 01 64), empty cookie: value 30 05 02 01 64 04 00 (7 octets)
// content 2+22 + 2+7 = 33 (0x21)
const ctl_100 = "30 21 04 16 " ++ oid_hex ++ " 04 07 30 05 02 01 64 04 00";

test "controls: paged request control, non-critical and critical" {
    var buf: [128]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    const c = [_]controls.Control{.{ .oid = controls.oid.paged_results, .value = hx("30 05 02 01 64 04 00") }};
    try controls.writeControls(&w, &c);
    try testing.expectEqualSlices(u8, hx("a0 23 " ++ ctl_100), w.buffered());
    try testing.expectEqual(w.buffered().len, controls.controlsSize(&c));

    // criticality TRUE adds 01 01 ff: content 36 (0x24), wrapper 38 (0x26)
    var w2 = std.Io.Writer.fixed(&buf);
    const cc = [_]controls.Control{.{ .oid = controls.oid.paged_results, .critical = true, .value = hx("30 05 02 01 64 04 00") }};
    try controls.writeControls(&w2, &cc);
    try testing.expectEqualSlices(u8, hx("a0 26 30 24 04 16 " ++ oid_hex ++ " 01 01 ff 04 07 30 05 02 01 64 04 00"), w2.buffered());

    // no controls: nothing at all; a control without value
    var w3 = std.Io.Writer.fixed(&buf);
    try controls.writeControls(&w3, &.{});
    try testing.expectEqual(@as(usize, 0), w3.buffered().len);
    try testing.expectEqual(@as(usize, 0), controls.controlsSize(&.{}));
    const nv = [_]controls.Control{.{ .oid = "1.2" }};
    try controls.writeControls(&w3, &nv);
    try testing.expectEqualSlices(u8, hx("a0 07 30 05 04 03 31 2e 32"), w3.buffered());
}

test "paged: value encoding (RFC 2696 §2)" {
    var buf: [64]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try controls.paged.writeValue(&w, 100, "");
    try testing.expectEqualSlices(u8, hx("30 05 02 01 64 04 00"), w.buffered());
    try testing.expectEqual(w.buffered().len, controls.paged.valueSize(100, ""));
    var w2 = std.Io.Writer.fixed(&buf);
    try controls.paged.writeValue(&w2, 1000, "abc");
    try testing.expectEqualSlices(u8, hx("30 09 02 02 03 e8 04 03 61 62 63"), w2.buffered());

    const v = try controls.paged.parseValue(hx("30 09 02 02 03 e8 04 03 61 62 63"));
    try testing.expectEqual(@as(u31, 1000), v.size);
    try testing.expectEqualStrings("abc", v.cookie);
    // refusals: negative size, size past u31, missing cookie, trailing, wrong tag
    try testing.expectError(error.ProtocolViolation, controls.paged.parseValue(hx("30 05 02 01 ff 04 00")));
    try testing.expectError(error.ProtocolViolation, controls.paged.parseValue(hx("30 08 02 04 80 00 00 00 04 00")));
    try testing.expectError(error.ProtocolViolation, controls.paged.parseValue(hx("30 03 02 01 01")));
    try testing.expectError(error.ProtocolViolation, controls.paged.parseValue(hx("30 05 02 01 01 04 00 00")));
    try testing.expectError(error.ProtocolViolation, controls.paged.parseValue(hx("30 05 02 01 01 04 00 04 00")));
    try testing.expectError(error.ProtocolViolation, controls.paged.parseValue(hx("31 05 02 01 01 04 00")));
}

test "controls: a SearchRequest carries its controls after the filter and attributes" {
    // base "", baseObject, never, 0, 0, FALSE, (a=b), no attributes: body 27 (1b);
    // message content 3 + 29 + 37 = 69 (45)
    const req: ldap.SearchRequest = .{
        .base = "",
        .scope = .base_object,
        .filter = "(a=b)",
        .controls = &.{.{ .oid = controls.oid.paged_results, .value = hx("30 05 02 01 64 04 00") }},
    };
    var buf: [128]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try wire.writeSearchRequest(&w, 1, req);
    try testing.expectEqualSlices(u8, hx("30 45 02 01 01 63 1b 04 00 0a 01 00 0a 01 00 02 01 00 02 01 00 01 01 00 " ++
        "a3 06 04 01 61 04 01 62 30 00 a0 23 " ++ ctl_100), w.buffered());
}

test "controls: decoding a response's controls" {
    const done_ctl = "30 34 02 01 01 65 07 0a 01 00 04 00 04 00 a0 26 30 24 04 16 " ++ oid_hex ++
        " 04 0a 30 08 02 01 00 04 03 61 62 63";
    const m = try wire.parseMessage(hx(done_ctl));
    try testing.expect(m.controls != null);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const cs = try controls.decode(arena.allocator(), m.controls.?);
    try testing.expectEqual(@as(usize, 1), cs.len);
    try testing.expectEqualStrings(controls.oid.paged_results, cs[0].oid);
    try testing.expect(!cs[0].critical);
    const v = (try controls.paged.fromResponse(cs)).?;
    try testing.expectEqualStrings("abc", v.cookie);
    try testing.expectEqual(@as(u31, 0), v.size);
    try testing.expect((try controls.paged.fromResponse(&.{})) == null);
    // a message without controls
    const m2 = try wire.parseMessage(hx("30 0c 02 01 01 65 07 0a 01 00 04 00 04 00"));
    try testing.expect(m2.controls == null);
    // refusals: a control with a trailing element, a paging control without value
    try testing.expectError(error.ProtocolViolation, controls.decode(arena.allocator(), hx("30 08 04 01 31 04 00 04 00 05 00")));
    const nov = [_]controls.Control{.{ .oid = controls.oid.paged_results }};
    try testing.expectError(error.ProtocolViolation, controls.paged.fromResponse(&nov));
}

const e1 = "30 1d 02 01 01 64 18 04 09 63 6e 3d 61 2c 64 63 3d 78 30 0b 30 09 04 02 63 6e 31 03 04 01 61";
const e2 = "30 1d 02 01 02 64 18 04 09 63 6e 3d 62 2c 64 63 3d 78 30 0b 30 09 04 02 63 6e 31 03 04 01 62";
const done1_abc = "30 34 02 01 01 65 07 0a 01 00 04 00 04 00 a0 26 30 24 04 16 " ++ oid_hex ++
    " 04 0a 30 08 02 01 00 04 03 61 62 63";
// final page: size 0, empty cookie: value 30 05 02 01 00 04 00; content 24 + 9 = 33 (21)
const done2_end = "30 31 02 01 02 65 07 0a 01 00 04 00 04 00 a0 23 30 21 04 16 " ++ oid_hex ++
    " 04 07 30 05 02 01 00 04 00";

test "Client.searchPaged: follows the cookie over two pages" {
    var rd = std.Io.Reader.fixed(hx(e1 ++ " " ++ done1_abc ++ " " ++ e2 ++ " " ++ done2_end));
    var out: [512]u8 = undefined;
    var wr = std.Io.Writer.fixed(&out);
    var c = ldap.Client.init(&rd, &wr);
    var res = try c.searchPaged(testing.allocator, .{ .base = "", .scope = .base_object, .filter = "(a=b)" }, 100);
    defer res.deinit();
    try testing.expectEqual(@as(usize, 2), res.entries.len);
    try testing.expectEqualStrings("cn=a,dc=x", res.entries[0].dn);
    try testing.expectEqualStrings("cn=b,dc=x", res.entries[1].dn);
    try testing.expectEqual(ldap.ResultCode.success, res.done.code);
    try testing.expectEqual(@as(u31, 0), (try controls.paged.fromResponse(res.controls)).?.cookie.len);
    // first request: id 1, empty cookie; second: id 2, cookie "abc" (30 08 02 01 64 04 03 61 62 63)
    const first = "30 45 02 01 01 63 1b 04 00 0a 01 00 0a 01 00 02 01 00 02 01 00 01 01 00 " ++
        "a3 06 04 01 61 04 01 62 30 00 a0 23 " ++ ctl_100;
    try testing.expect(std.mem.startsWith(u8, wr.buffered(), hx(first)));
    const second = "30 48 02 01 02 63 1b 04 00 0a 01 00 0a 01 00 02 01 00 02 01 00 01 01 00 " ++
        "a3 06 04 01 61 04 01 62 30 00 a0 26 30 24 04 16 " ++ oid_hex ++ " 04 0a 30 08 02 01 64 04 03 61 62 63";
    try testing.expectEqualSlices(u8, hx(second), wr.buffered()[hexLen(first)..]);
}

test "Client.searchPaged: under allocation failure" {
    const S = struct {
        fn run(gpa: std.mem.Allocator) !void {
            var rd = std.Io.Reader.fixed(hx(e1 ++ " " ++ done1_abc ++ " " ++ e2 ++ " " ++ done2_end));
            var out: [512]u8 = undefined;
            var wr = std.Io.Writer.fixed(&out);
            var c = ldap.Client.init(&rd, &wr);
            var res = try c.searchPaged(gpa, .{ .base = "", .scope = .base_object, .filter = "(a=b)" }, 100);
            res.deinit();
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, S.run, .{});
}

test "Client.searchPaged: ends on a done without the control, on a failure, refuses size 0" {
    var rd: std.Io.Reader = undefined;
    var out: [512]u8 = undefined;
    var wr: std.Io.Writer = undefined;
    // server that does not page: plain done
    rd = std.Io.Reader.fixed(hx(e1 ++ " 30 0c 02 01 01 65 07 0a 01 00 04 00 04 00"));
    wr = std.Io.Writer.fixed(&out);
    var c = ldap.Client.init(&rd, &wr);
    var res = try c.searchPaged(testing.allocator, .{ .base = "", .scope = .base_object }, 10);
    try testing.expectEqual(@as(usize, 1), res.entries.len);
    res.deinit();
    // failure (sizeLimitExceeded = 4) with a cookie present: not followed
    rd = std.Io.Reader.fixed(hx("30 34 02 01 01 65 07 0a 01 04 04 00 04 00 a0 26 30 24 04 16 " ++ oid_hex ++ " 04 0a 30 08 02 01 00 04 03 61 62 63"));
    wr = std.Io.Writer.fixed(&out);
    c = ldap.Client.init(&rd, &wr);
    res = try c.searchPaged(testing.allocator, .{ .base = "", .scope = .base_object }, 10);
    try testing.expectEqual(ldap.ResultCode.size_limit_exceeded, res.done.code);
    res.deinit();
    // size 0
    try testing.expectError(error.InvalidPageSize, c.searchPaged(testing.allocator, .{ .base = "", .scope = .base_object }, 0));
    // a malformed paging value is a protocol violation
    rd = std.Io.Reader.fixed(hx("30 2a 02 01 01 65 07 0a 01 00 04 00 04 00 a0 1c 30 1a 04 16 " ++ oid_hex ++ " 04 00"));
    c = ldap.Client.init(&rd, &wr);
    wr = std.Io.Writer.fixed(&out);
    try testing.expectError(error.ProtocolViolation, c.searchPaged(testing.allocator, .{ .base = "", .scope = .base_object }, 10));
}
