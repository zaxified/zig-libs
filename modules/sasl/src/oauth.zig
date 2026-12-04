// SPDX-License-Identifier: MIT

//! OAuth 2.0 bearer tokens over SASL: OAUTHBEARER (RFC 7628) and Google's /
//! Microsoft's XOAUTH2. The client's initial response, the server's reading
//! of it, and OAUTHBEARER's error result (a JSON object, RFC 7628 §3.2.2) both
//! ways. Getting the token (a device flow, a refresh) is not here: the caller
//! brings it.
//!
//! A token must be printable ASCII without space (VCHAR, 0x21–0x7E; RFC
//! 6750's b64token is a subset), so it cannot forge the `\x01` separators;
//! the check runs without a branch per byte (the token is a credential).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

pub const Error = error{
    /// A token that is empty or holds a byte outside VCHAR, or a user / host
    /// / port with a `\x01` separator or a NUL.
    InvalidCredential,
    /// The peer's message is not one the mechanism defines.
    MalformedMessage,
    /// An error result that is not a JSON object of string fields (or not
    /// UTF-8, or holds a NUL, or nests too deep).
    InvalidErrorResult,
};

const kvsep = "\x01";

/// 1 when the byte is not VCHAR, without a branch.
inline fn badTokenByte(c: u8) u8 {
    const t: i16 = @as(i16, c) - 0x21;
    const lo: u16 = @as(u16, @bitCast(t)) >> 15; // c < 0x21
    const hi: u16 = @as(u16, @bitCast(@as(i16, 0x5d) - t)) >> 15; // c > 0x7e
    return @intCast(lo | hi);
}

fn checkToken(token: []const u8) Error!void {
    if (token.len == 0) return error.InvalidCredential;
    var bad: u8 = 0;
    for (token) |c| bad |= badTokenByte(c);
    if (bad != 0) return error.InvalidCredential;
}

/// No NUL and no `\x01`.
fn checkField(s: []const u8) Error!void {
    var bad: u8 = 0;
    for (s) |c| bad |= @intCast((@as(u16, c) -% 2) >> 15); // c < 2
    if (bad != 0) return error.InvalidCredential;
}

pub const oauthbearer = struct {
    pub const name = "OAUTHBEARER";

    pub const Response = struct {
        /// The authorization identity (GS2 `a=`), empty for none.
        authzid: []const u8 = "",
        /// `host=` and `port=` (RFC 7628 §3.1, optional).
        host: ?[]const u8 = null,
        port: ?u16 = null,
        /// The bearer token; null for an empty `auth=`, which asks the server
        /// for its error result naming the discovery document (as libpq
        /// does first when it has no token yet).
        token: ?[]const u8,
    };

    /// The client's initial response:
    /// `n,[a=<authzid>],\x01[host=…\x01][port=…\x01]auth=Bearer <token>\x01\x01`.
    pub fn initialResponse(w: *Writer, r: Response) (Error || Writer.Error)!void {
        try checkField(r.authzid);
        if (r.host) |h| try checkField(h);
        if (r.token) |t| try checkToken(t);
        try w.writeAll("n,");
        if (r.authzid.len != 0) {
            try w.writeAll("a=");
            for (r.authzid) |c| switch (c) {
                ',' => try w.writeAll("=2C"),
                '=' => try w.writeAll("=3D"),
                else => try w.writeByte(c),
            };
        }
        try w.writeAll("," ++ kvsep);
        if (r.host) |h| try w.print("host={s}" ++ kvsep, .{h});
        if (r.port) |p| try w.print("port={d}" ++ kvsep, .{p});
        try w.writeAll("auth=");
        if (r.token) |t| {
            try w.writeAll("Bearer ");
            try w.writeAll(t);
        }
        try w.writeAll(kvsep ++ kvsep);
    }

    /// Length of what `initialResponse` writes for `r` (the field checks aside).
    pub fn initialResponseLen(r: Response) usize {
        var n: usize = "n,".len;
        if (r.authzid.len != 0) {
            n += "a=".len;
            for (r.authzid) |c| n += if (c == ',' or c == '=') @as(usize, 3) else 1;
        }
        n += ",".len + kvsep.len;
        if (r.host) |h| n += "host=".len + h.len + kvsep.len;
        if (r.port) |p| n += "port=".len + std.fmt.count("{d}", .{p}) + kvsep.len;
        n += "auth=".len + 2 * kvsep.len;
        if (r.token) |t| n += "Bearer ".len + t.len;
        return n;
    }

    /// The client's answer to the server's error result (RFC 7628 §3.2.3).
    pub const error_ack = kvsep;

    pub const Initial = struct {
        /// GS2 `a=`, still escaped (`=2C`, `=3D`); empty for none.
        authzid: []const u8,
        /// `host=` and `port=` as sent; each at most once (a second one is
        /// `MalformedMessage`, as a second `auth=` is).
        host: ?[]const u8 = null,
        port: ?[]const u8 = null,
        /// The token after `Bearer ` (the scheme read case-insensitively), or
        /// null for an empty `auth=`.
        token: ?[]const u8,
    };

    /// Reads a client's initial response (slices into `msg`). Channel binding
    /// is refused (`p=`), as RFC 7628 §3.1 defines none.
    pub fn parse(msg: []const u8) Error!Initial {
        if (msg.len < 3 or msg[1] != ',') return error.MalformedMessage;
        if (msg[0] != 'n' and msg[0] != 'y') return error.MalformedMessage;
        const c2 = std.mem.indexOfScalarPos(u8, msg, 2, ',') orelse return error.MalformedMessage;
        const a = msg[2..c2];
        if (a.len != 0 and !std.mem.startsWith(u8, a, "a=")) return error.MalformedMessage;
        var r: Initial = .{ .authzid = if (a.len == 0) "" else a[2..], .token = null };
        const rest = msg[c2 + 1 ..];
        // `\x01` … `\x01\x01`: at least three, the opening one not shared
        // with the closing pair.
        if (rest.len < 3 or !std.mem.startsWith(u8, rest, kvsep) or !std.mem.endsWith(u8, rest, kvsep ++ kvsep)) return error.MalformedMessage;
        var have_auth = false;
        var it = std.mem.splitScalar(u8, rest[1 .. rest.len - 2], kvsep[0]);
        while (it.next()) |kv| {
            const eq = std.mem.indexOfScalar(u8, kv, '=') orelse return error.MalformedMessage;
            const key = kv[0..eq];
            const value = kv[eq + 1 ..];
            if (key.len == 0) return error.MalformedMessage;
            for (key) |c| if (!std.ascii.isAlphabetic(c)) return error.MalformedMessage;
            if (std.mem.eql(u8, key, "auth")) {
                if (have_auth) return error.MalformedMessage;
                have_auth = true;
                if (value.len == 0) continue;
                if (value.len < 7 or !std.ascii.eqlIgnoreCase(value[0..7], "Bearer ")) return error.MalformedMessage;
                const t = std.mem.trimStart(u8, value[7..], " ");
                checkToken(t) catch return error.MalformedMessage;
                r.token = t;
            } else if (std.mem.eql(u8, key, "host")) {
                // Twice is ambiguous, as for `auth`: refused, not last-wins.
                if (r.host != null) return error.MalformedMessage;
                r.host = value;
            } else if (std.mem.eql(u8, key, "port")) {
                if (r.port != null) return error.MalformedMessage;
                r.port = value;
            }
        }
        if (!have_auth) return error.MalformedMessage;
        return r;
    }

    pub const ErrorResult = struct {
        status: ?[]u8 = null,
        scope: ?[]u8 = null,
        /// `openid-configuration`: the discovery document's URI.
        discovery_uri: ?[]u8 = null,

        pub fn deinit(r: *ErrorResult, gpa: Allocator) void {
            for ([_]?[]u8{ r.status, r.scope, r.discovery_uri }) |p| if (p) |x| gpa.free(x);
        }
    };

    /// The deepest nesting accepted in an error result.
    const max_nesting = 8;

    /// The error result's three fields (strings, at the top level, once each;
    /// anything else ignored), read as libpq reads it: a NUL or invalid
    /// UTF-8 anywhere, a repeated or non-string wanted field, or containers
    /// nested past eight, refuse the whole result.
    pub fn parseErrorResult(gpa: Allocator, msg: []const u8) (Error || Allocator.Error)!ErrorResult {
        if (std.mem.indexOfScalar(u8, msg, 0) != null) return error.InvalidErrorResult;
        if (!std.unicode.utf8ValidateSlice(msg)) return error.InvalidErrorResult;
        var scanner: std.json.Scanner = .initCompleteInput(gpa, msg);
        defer scanner.deinit();
        var r: ErrorResult = .{};
        errdefer r.deinit(gpa);
        // Per open container: an object (expecting a key next, or a value) or
        // an array.
        const Frame = struct { object: bool, want_key: bool };
        var stack: [max_nesting]Frame = undefined;
        var depth: usize = 0;
        var target: ?*?[]u8 = null;
        var seen_top = false;
        while (true) {
            const tok = scanner.nextAlloc(gpa, .alloc_always) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidErrorResult,
            };
            defer switch (tok) {
                .allocated_string, .allocated_number => |x| gpa.free(x),
                else => {},
            };
            // A value completes in its parent object: a key comes next.
            const is_value_start = switch (tok) {
                .object_begin, .array_begin, .allocated_string, .allocated_number, .true, .false, .null => true,
                else => false,
            };
            if (depth == 0 and tok != .end_of_document) {
                if (seen_top or tok != .object_begin) return error.InvalidErrorResult;
            }
            if (is_value_start and depth > 0 and stack[depth - 1].object and stack[depth - 1].want_key) {
                // A key (the scanner only gives a string here).
                const key = tok.allocated_string;
                stack[depth - 1].want_key = false;
                if (depth == 1) {
                    if (std.mem.eql(u8, key, "status")) target = &r.status else if (std.mem.eql(u8, key, "scope")) target = &r.scope else if (std.mem.eql(u8, key, "openid-configuration")) target = &r.discovery_uri;
                }
                continue;
            }
            switch (tok) {
                .end_of_document => break,
                .object_begin, .array_begin => {
                    if (target != null) return error.InvalidErrorResult;
                    if (depth == max_nesting) return error.InvalidErrorResult;
                    stack[depth] = .{ .object = tok == .object_begin, .want_key = true };
                    depth += 1;
                    seen_top = true;
                },
                .object_end, .array_end => {
                    depth -= 1;
                    if (depth > 0 and stack[depth - 1].object) stack[depth - 1].want_key = true;
                },
                .allocated_string => |str| {
                    if (target) |t| {
                        if (t.* != null) return error.InvalidErrorResult; // a duplicate
                        t.* = try gpa.dupe(u8, str);
                        target = null;
                    }
                    if (stack[depth - 1].object) stack[depth - 1].want_key = true;
                },
                .allocated_number => {
                    if (target != null) return error.InvalidErrorResult;
                    if (stack[depth - 1].object) stack[depth - 1].want_key = true;
                },
                .true, .false, .null => {
                    if (target != null) return error.InvalidErrorResult;
                    if (stack[depth - 1].object) stack[depth - 1].want_key = true;
                },
                else => return error.InvalidErrorResult,
            }
        }
        return r;
    }

    /// A server's error result (RFC 7628 §3.2.2): `status` (RFC 6750's
    /// error codes, e.g. `invalid_token`), and optionally the scope and the
    /// discovery document a client should use.
    pub fn formatErrorResult(w: *Writer, status: []const u8, scope: ?[]const u8, discovery_uri: ?[]const u8) Writer.Error!void {
        try w.print("{{\"status\":{f}", .{std.json.fmt(status, .{})});
        if (scope) |s| try w.print(",\"scope\":{f}", .{std.json.fmt(s, .{})});
        if (discovery_uri) |u| try w.print(",\"openid-configuration\":{f}", .{std.json.fmt(u, .{})});
        try w.writeAll("}");
    }
};

pub const xoauth2 = struct {
    pub const name = "XOAUTH2";

    /// `user=<user>\x01auth=Bearer <token>\x01\x01`.
    pub fn initialResponse(w: *Writer, user: []const u8, token: []const u8) (Error || Writer.Error)!void {
        try checkField(user);
        try checkToken(token);
        try w.writeAll("user=");
        try w.writeAll(user);
        try w.writeAll(kvsep ++ "auth=Bearer ");
        try w.writeAll(token);
        try w.writeAll(kvsep ++ kvsep);
    }

    pub fn initialResponseLen(user: []const u8, token: []const u8) usize {
        return "user=".len + user.len + (kvsep ++ "auth=Bearer ").len + token.len + 2;
    }

    pub const Initial = struct { user: []const u8, token: []const u8 };

    pub fn parse(msg: []const u8) Error!Initial {
        const head = "user=";
        const mid = kvsep ++ "auth=Bearer ";
        if (!std.mem.startsWith(u8, msg, head) or !std.mem.endsWith(u8, msg, kvsep ++ kvsep)) return error.MalformedMessage;
        const body = msg[head.len .. msg.len - 2];
        const at = std.mem.indexOf(u8, body, mid) orelse return error.MalformedMessage;
        const r: Initial = .{ .user = body[0..at], .token = body[at + mid.len ..] };
        checkField(r.user) catch return error.MalformedMessage;
        checkToken(r.token) catch return error.MalformedMessage;
        return r;
    }
};

const testing = std.testing;

fn written(buf: []u8, r: oauthbearer.Response) ![]const u8 {
    var w: Writer = .fixed(buf);
    try oauthbearer.initialResponse(&w, r);
    return w.buffered();
}

test "OAUTHBEARER initialResponseLen matches what initialResponse writes" {
    var buf: [256]u8 = undefined;
    const cases = [_]oauthbearer.Response{
        .{ .token = "tok" },
        .{ .token = null },
        .{ .authzid = "a,b=c", .token = "tok" },
        .{ .authzid = "user@example.com", .host = "server.example.com", .port = 143, .token = "vF9dft4q" },
        .{ .port = 0, .token = "t" },
        .{ .port = 65535, .token = "t" },
    };
    for (cases) |r| try testing.expectEqual((try written(&buf, r)).len, oauthbearer.initialResponseLen(r));
}

test "OAUTHBEARER initial responses: RFC 7628 §4.1's shape, discovery, bearer" {
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings("n,a=user@example.com,\x01host=server.example.com\x01port=143\x01auth=Bearer vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==\x01\x01", try written(&buf, .{
        .authzid = "user@example.com",
        .host = "server.example.com",
        .port = 143,
        .token = "vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==",
    }));
    try testing.expectEqualStrings("n,,\x01auth=\x01\x01", try written(&buf, .{ .token = null }));
    try testing.expectEqualStrings("n,,\x01auth=Bearer tok\x01\x01", try written(&buf, .{ .token = "tok" }));
    try testing.expectEqualStrings("n,a=a=3Db=2Cc,\x01auth=Bearer t\x01\x01", try written(&buf, .{ .authzid = "a=b,c", .token = "t" }));
}

test "OAUTHBEARER: forged separators and bad tokens are refused" {
    var buf: [256]u8 = undefined;
    for ([_][]const u8{ "", "a b", "a\x01b", "tok\x7f", "\x00" }) |bad|
        try testing.expectError(error.InvalidCredential, written(&buf, .{ .token = bad }));
    try testing.expectError(error.InvalidCredential, written(&buf, .{ .authzid = "u\x01", .token = "t" }));
    try testing.expectError(error.InvalidCredential, written(&buf, .{ .host = "h\x01auth=x", .token = "t" }));
}

test "OAUTHBEARER: a message too short to hold its separators is malformed, not a panic" {
    // Found by the fuzz driver (sasl-text): "\x01\x01" both starts with the
    // opening separator and ends with the closing pair.
    for ([_][]const u8{ "n,,\x01\x01", "n,,\x01", "n,,", "y,a=u,\x01\x01", "n,,\x01\x01\x01" }) |m|
        try testing.expectError(error.MalformedMessage, oauthbearer.parse(m));
}

test "OAUTHBEARER: host, port and auth each at most once" {
    for ([_][]const u8{
        "n,,\x01host=a\x01host=b\x01auth=Bearer t\x01\x01",
        "n,,\x01port=1\x01port=2\x01auth=Bearer t\x01\x01",
        "n,,\x01auth=Bearer t\x01auth=Bearer u\x01\x01",
    }) |m| try testing.expectError(error.MalformedMessage, oauthbearer.parse(m));
    const one = try oauthbearer.parse("n,,\x01host=a\x01port=1\x01auth=Bearer t\x01\x01");
    try testing.expectEqualStrings("a", one.host.?);
    try testing.expectEqualStrings("1", one.port.?);
}

test "OAUTHBEARER error result: an empty or non-object text is not an error result" {
    for ([_][]const u8{ "", " ", "[]", "\"x\"", "{" }) |m|
        try testing.expectError(error.InvalidErrorResult, oauthbearer.parseErrorResult(testing.allocator, m));
}

test "OAUTHBEARER: the server reads what the client writes" {
    var buf: [256]u8 = undefined;
    const msg = try written(&buf, .{ .authzid = "u", .host = "h", .port = 5432, .token = "abc.def" });
    const r = try oauthbearer.parse(msg);
    try testing.expectEqualStrings("u", r.authzid);
    try testing.expectEqualStrings("h", r.host.?);
    try testing.expectEqualStrings("5432", r.port.?);
    try testing.expectEqualStrings("abc.def", r.token.?);
    const d = try oauthbearer.parse("n,,\x01auth=\x01\x01");
    try testing.expect(d.token == null);
    // The scheme is case-insensitive (RFC 6750 §2.1 via RFC 7235).
    try testing.expectEqualStrings("t", (try oauthbearer.parse("n,,\x01auth=bEaReR t\x01\x01")).token.?);
    for ([_][]const u8{
        "",
        "p=tls-unique,,\x01auth=Bearer t\x01\x01",
        "n,,\x01host=h\x01\x01", // no auth
        "n,,\x01auth=Bearer t\x01auth=Bearer u\x01\x01",
        "n,,\x01auth=Basic dTpw\x01\x01",
        "n,,auth=Bearer t\x01\x01",
        "n,,\x01auth=Bearer t\x01",
        "n,x=y,\x01auth=Bearer t\x01\x01",
        "n,,\x01=v\x01auth=Bearer t\x01\x01",
        "n,,\x01auth=Bearer a b\x01\x01",
    }) |bad| try testing.expectError(error.MalformedMessage, oauthbearer.parse(bad));
}

test "OAUTHBEARER error result: the three string fields, nothing else trusted" {
    var r = try oauthbearer.parseErrorResult(testing.allocator,
        \\{"status":"invalid_token","scope":"openid db","openid-configuration":"https://ex.com/.well-known/openid-configuration","extra":{"status":"x"},"n":1}
    );
    defer r.deinit(testing.allocator);
    try testing.expectEqualStrings("invalid_token", r.status.?);
    try testing.expectEqualStrings("openid db", r.scope.?);
    try testing.expectEqualStrings("https://ex.com/.well-known/openid-configuration", r.discovery_uri.?);
    for ([_][]const u8{
        "[]",
        "\"x\"",
        "{\"status\":1}",
        "{\"status\":[\"a\"]}",
        "{\"status\":\"a\",\"status\":\"b\"}",
        "{\"status\":\"a\"",
        "{\"s\":\"\xff\"}",
        "{\"status\":\"a\x00\"}",
        "{\"a\":[[[[[[[[1]]]]]]]]}",
        "{\"status\":true}",
        "{\"scope\":false}",
        "{\"openid-configuration\":null}",
    }) |bad| try testing.expectError(error.InvalidErrorResult, oauthbearer.parseErrorResult(testing.allocator, bad));
}

test "OAUTHBEARER error result: nesting up to eight deep is read; fields after nested values and scalars too" {
    var r = try oauthbearer.parseErrorResult(testing.allocator, "{\"a\":[[[[[[[1]]]]]]],\"status\":\"s\"}");
    defer r.deinit(testing.allocator);
    try testing.expectEqualStrings("s", r.status.?);
    const Case = struct { json: []const u8, status: []const u8 };
    for ([_]Case{
        .{ .json = "{\"extra\":{\"x\":\"y\"},\"status\":\"s1\"}", .status = "s1" },
        .{ .json = "{\"extra\":[1,{\"x\":[]}],\"status\":\"s2\"}", .status = "s2" },
        .{ .json = "{\"n\":1,\"status\":\"s3\"}", .status = "s3" },
        .{ .json = "{\"a\":true,\"status\":\"s4\"}", .status = "s4" },
        .{ .json = "{\"a\":false,\"b\":null,\"status\":\"s5\"}", .status = "s5" },
    }) |c| {
        var e = try oauthbearer.parseErrorResult(testing.allocator, c.json);
        defer e.deinit(testing.allocator);
        try testing.expectEqualStrings(c.status, e.status.?);
    }
}

test "OAUTHBEARER error result: a server's result reads back" {
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try oauthbearer.formatErrorResult(&aw.writer, "invalid_token", "openid \"db\"", "https://ex.com/.well-known/openid-configuration");
    var r = try oauthbearer.parseErrorResult(testing.allocator, aw.written());
    defer r.deinit(testing.allocator);
    try testing.expectEqualStrings("invalid_token", r.status.?);
    try testing.expectEqualStrings("openid \"db\"", r.scope.?);
    try testing.expectEqualStrings("https://ex.com/.well-known/openid-configuration", r.discovery_uri.?);
}

test "XOAUTH2: Google's form both ways; forged fields refused" {
    var buf: [128]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try xoauth2.initialResponse(&w, "someuser@example.com", "ya29.vF9dft4qmTc2Nvb3RlckBhdGF2aXN0YS5jb20");
    try testing.expectEqualStrings("user=someuser@example.com\x01auth=Bearer ya29.vF9dft4qmTc2Nvb3RlckBhdGF2aXN0YS5jb20\x01\x01", w.buffered());
    try testing.expectEqual(xoauth2.initialResponseLen("someuser@example.com", "ya29.vF9dft4qmTc2Nvb3RlckBhdGF2aXN0YS5jb20"), w.buffered().len);
    const r = try xoauth2.parse(w.buffered());
    try testing.expectEqualStrings("someuser@example.com", r.user);
    try testing.expectEqualStrings("ya29.vF9dft4qmTc2Nvb3RlckBhdGF2aXN0YS5jb20", r.token);
    var w2: Writer = .fixed(&buf);
    try testing.expectError(error.InvalidCredential, xoauth2.initialResponse(&w2, "u\x01auth=x", "t"));
    try testing.expectError(error.InvalidCredential, xoauth2.initialResponse(&w2, "u", "t t"));
    for ([_][]const u8{ "user=u\x01auth=Bearer \x01\x01", "user=u\x01auth=t\x01\x01", "u\x01auth=Bearer t\x01\x01" }) |bad|
        try testing.expectError(error.MalformedMessage, xoauth2.parse(bad));
}

test "XOAUTH2: Google's documented example (frozen KAT)" {
    // https://developers.google.com/workspace/gmail/imap/xoauth2-protocol,
    // "SASL XOAUTH2 mechanism": the initial client response and its base64.
    const raw = "user=someuser@example.com\x01auth=Bearer ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg\x01\x01";
    const b64 = "dXNlcj1zb21ldXNlckBleGFtcGxlLmNvbQFhdXRoPUJlYXJlciB5YTI5LnZGOWRmdDRxbVRjMk52YjNSbGNrQmhkSFJoZG1semRHRXVZMjl0Q2cBAQ==";
    var buf: [128]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try xoauth2.initialResponse(&w, "someuser@example.com", "ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg");
    try testing.expectEqualStrings(raw, w.buffered());
    var enc: [128]u8 = undefined;
    try testing.expectEqualStrings(b64, std.base64.standard.Encoder.encode(&enc, w.buffered()));
    var dec: [96]u8 = undefined;
    const n = try std.base64.standard.Decoder.calcSizeForSlice(b64);
    try std.base64.standard.Decoder.decode(dec[0..n], b64);
    const r = try xoauth2.parse(dec[0..n]);
    try testing.expectEqualStrings("someuser@example.com", r.user);
    try testing.expectEqualStrings("ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg", r.token);
}

test "tokens are VCHAR (0x21-0x7E); fields exclude only NUL and \\x01" {
    var buf: [256]u8 = undefined;
    var vchar: [0x7e - 0x21 + 1]u8 = undefined;
    for (&vchar, 0x21..) |*c, i| c.* = @intCast(i);
    const msg = try written(&buf, .{ .token = &vchar });
    try testing.expectEqualStrings(&vchar, (try oauthbearer.parse(msg)).token.?);
    // Other control bytes are fine in a user name, authzid or host (only \x00 and \x01 forge a separator).
    _ = try written(&buf, .{ .authzid = "a\x02b", .host = "h\x1f", .token = "t" });
    var w: Writer = .fixed(&buf);
    try xoauth2.initialResponse(&w, "u\x02", "t");
}

test "OAUTHBEARER parse: GS2 header, separators, key alphabet and the Bearer scheme (RFC 7628 §3.1, RFC 6750 §2.1)" {
    // y: the client supports binding but the server does not offer it (RFC 5801 §4): allowed.
    try testing.expectEqualStrings("t", (try oauthbearer.parse("y,,\x01auth=Bearer t\x01\x01")).token.?);
    for ([_][]const u8{
        "nX,\x01auth=Bearer t\x01\x01", // the second byte of the header is a comma
        "x,,\x01auth=Bearer t\x01\x01", // the flag is n, y or p=
        "n,,Xauth=Bearer t\x01\x01", // the key-value part opens with \x01
        "n,,\x01auth=Bearer tt\x01X", // and closes with \x01\x01
        "n,,\x01a1=v\x01auth=Bearer t\x01\x01", // key = 1*ALPHA
        "n,,\x01auth=Bear\x01\x01", // a value shorter than the scheme
    }) |bad| try testing.expectError(error.MalformedMessage, oauthbearer.parse(bad));
    // credentials = "Bearer" 1*SP b64token
    try testing.expectEqualStrings("t", (try oauthbearer.parse("n,,\x01auth=Bearer   t\x01\x01")).token.?);
}
