// SPDX-License-Identifier: MIT
//! `Client.bindPlain` and `Client.bindScram` over scripted server answers.
//! The SCRAM exchange is RFC 7677 §3's SCRAM-SHA-256 example (user "user",
//! password "pencil"): the expected client messages and the server's
//! messages are the RFC's text, not this module's output.

const std = @import("std");
const testing = std.testing;
const ldap = @import("root.zig");

/// A BindResponse (message id `id`) with result `code` and serverSaslCreds
/// `creds` (omitted when null). Short forms only: every length < 128.
fn bindResponse(buf: []u8, id: u8, code: u8, creds: ?[]const u8) []const u8 {
    const creds_len: usize = if (creds) |c| 2 + c.len else 0;
    const body_len = 3 + 2 + 2 + creds_len; // resultCode, matchedDN "", diagnostic ""
    const msg_len = 3 + 2 + body_len;
    std.debug.assert(msg_len < 128);
    var w: std.Io.Writer = .fixed(buf);
    w.writeAll(&.{ 0x30, @intCast(msg_len), 0x02, 0x01, id, 0x61, @intCast(body_len), 0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00 }) catch unreachable;
    if (creds) |c| {
        w.writeAll(&.{ 0x87, @intCast(c.len) }) catch unreachable;
        w.writeAll(c) catch unreachable;
    }
    return w.buffered();
}

const in_progress = 14;
const server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
const client_first = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
const client_final = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
const server_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
const opts: ldap.Client.ScramOptions = .{ .user = "user", .password = "pencil", .nonce = "rOprNGfwEbeRWgbNEkqO" };

fn contains(hay: []const u8, needle: []const u8) bool {
    return std.mem.find(u8, hay, needle) != null;
}

test "bindScram: RFC 7677 exchange, server-final with success" {
    var b1: [128]u8 = undefined;
    var b2: [128]u8 = undefined;
    const script = try std.mem.concat(testing.allocator, u8, &.{
        bindResponse(&b1, 1, in_progress, server_first),
        bindResponse(&b2, 2, 0, server_final),
    });
    defer testing.allocator.free(script);
    var rd = std.Io.Reader.fixed(script);
    var out: [512]u8 = undefined;
    var wr = std.Io.Writer.fixed(&out);
    var c = ldap.Client.init(&rd, &wr);
    const r = try c.bindScram(testing.allocator, opts);
    try testing.expect(r.isSuccess());
    const sent = wr.buffered();
    try testing.expect(contains(sent, "SCRAM-SHA-256"));
    try testing.expect(contains(sent, client_first));
    try testing.expect(contains(sent, client_final));
}

test "bindScram: server-final in a further in-progress step, closed with an empty response" {
    var b1: [128]u8 = undefined;
    var b2: [128]u8 = undefined;
    var b3: [128]u8 = undefined;
    const script = try std.mem.concat(testing.allocator, u8, &.{
        bindResponse(&b1, 1, in_progress, server_first),
        bindResponse(&b2, 2, in_progress, server_final),
        bindResponse(&b3, 3, 0, null),
    });
    defer testing.allocator.free(script);
    var rd = std.Io.Reader.fixed(script);
    var out: [512]u8 = undefined;
    var wr = std.Io.Writer.fixed(&out);
    var c = ldap.Client.init(&rd, &wr);
    const r = try c.bindScram(testing.allocator, opts);
    try testing.expect(r.isSuccess());
    // the third request carries an empty credentials string: ... 04 0d "SCRAM-SHA-256" 04 00
    try testing.expect(std.mem.endsWith(u8, wr.buffered(), "SCRAM-SHA-256\x04\x00"));
}

test "bindScram: a success with a wrong or missing server signature is ServerNotAuthenticated" {
    const bad = "v=AAAATRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
    for ([_]?[]const u8{ bad, null }) |final| {
        var b1: [128]u8 = undefined;
        var b2: [128]u8 = undefined;
        const script = try std.mem.concat(testing.allocator, u8, &.{
            bindResponse(&b1, 1, in_progress, server_first),
            bindResponse(&b2, 2, 0, final),
        });
        defer testing.allocator.free(script);
        var rd = std.Io.Reader.fixed(script);
        var out: [512]u8 = undefined;
        var wr = std.Io.Writer.fixed(&out);
        var c = ldap.Client.init(&rd, &wr);
        try testing.expectError(error.ServerNotAuthenticated, c.bindScram(testing.allocator, opts));
    }
}

test "bindScram: a success in answer to the client-first is ServerNotAuthenticated" {
    // with a server-first, a server-final or nothing beside it
    for ([_]?[]const u8{ null, server_first, "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=" }) |creds| {
        var b1: [128]u8 = undefined;
        var rd = std.Io.Reader.fixed(bindResponse(&b1, 1, 0, creds));
        var out: [512]u8 = undefined;
        var wr = std.Io.Writer.fixed(&out);
        var c = ldap.Client.init(&rd, &wr);
        try testing.expectError(error.ServerNotAuthenticated, c.bindScram(testing.allocator, opts));
    }
}

test "bindScram: a refusal at either step is the value; a missing challenge is a protocol violation" {
    {
        var b1: [128]u8 = undefined;
        var rd = std.Io.Reader.fixed(bindResponse(&b1, 1, 49, null)); // invalidCredentials at step 1
        var out: [512]u8 = undefined;
        var wr = std.Io.Writer.fixed(&out);
        var c = ldap.Client.init(&rd, &wr);
        const r = try c.bindScram(testing.allocator, opts);
        try testing.expectEqual(ldap.ResultCode.invalid_credentials, r.code);
    }
    {
        var b1: [128]u8 = undefined;
        var b2: [128]u8 = undefined;
        const script = try std.mem.concat(testing.allocator, u8, &.{
            bindResponse(&b1, 1, in_progress, server_first),
            bindResponse(&b2, 2, 49, "e=invalid-proof"),
        });
        defer testing.allocator.free(script);
        var rd = std.Io.Reader.fixed(script);
        var out: [512]u8 = undefined;
        var wr = std.Io.Writer.fixed(&out);
        var c = ldap.Client.init(&rd, &wr);
        const r = try c.bindScram(testing.allocator, opts);
        try testing.expectEqual(ldap.ResultCode.invalid_credentials, r.code);
    }
    {
        var b1: [128]u8 = undefined;
        var rd = std.Io.Reader.fixed(bindResponse(&b1, 1, in_progress, null));
        var out: [512]u8 = undefined;
        var wr = std.Io.Writer.fixed(&out);
        var c = ldap.Client.init(&rd, &wr);
        try testing.expectError(error.ProtocolViolation, c.bindScram(testing.allocator, opts));
    }
}

test "bindPlain: authzid NUL user NUL password in one step; refusals before sending" {
    var b1: [128]u8 = undefined;
    var rd = std.Io.Reader.fixed(bindResponse(&b1, 1, 0, null));
    var out: [256]u8 = undefined;
    var wr = std.Io.Writer.fixed(&out);
    var c = ldap.Client.init(&rd, &wr);
    const r = try c.bindPlain(testing.allocator, "", "tim", "tanstaaftanstaaf");
    try testing.expect(r.isSuccess());
    // RFC 4616 §4's example message: NUL "tim" NUL "tanstaaftanstaaf", after the mechanism
    try testing.expect(std.mem.endsWith(u8, wr.buffered(), "PLAIN\x04\x15\x00tim\x00tanstaaftanstaaf"));

    var rd2 = std.Io.Reader.fixed("");
    var out2: [64]u8 = undefined;
    var wr2 = std.Io.Writer.fixed(&out2);
    var c2 = ldap.Client.init(&rd2, &wr2);
    try testing.expectError(error.InvalidCredential, c2.bindPlain(testing.allocator, "", "tim", "pa\x00ss"));
    try testing.expectError(error.InvalidCredential, c2.bindPlain(testing.allocator, "", "tim", ""));
    try testing.expectEqual(@as(usize, 0), wr2.buffered().len);
}
