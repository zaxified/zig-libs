// SPDX-License-Identifier: MIT

//! The one-message mechanisms: PLAIN (RFC 4616), LOGIN (no RFC; the
//! draft-murchison-sasl-login form servers use), EXTERNAL (RFC 4422 App. A)
//! and ANONYMOUS (RFC 4505). Each gives the client's response; PLAIN, EXTERNAL
//! and ANONYMOUS also read it on the server's side (LOGIN is client-only: its
//! server side is two prompts and two answers, the protocol's own). Messages are raw; a protocol that base64-encodes them
//! (SMTP, IMAP) does that itself.
//!
//! PLAIN and LOGIN carry the password in the clear: only over a channel that
//! is already encrypted (RFC 4616 §5). The checks on a credential run without
//! a branch per byte (ctgrind `sasl/plain`); the server's reading of a PLAIN
//! message looks for its NUL separators byte by byte, which a timing observer
//! on the same machine can place.

const std = @import("std");
const Writer = std.Io.Writer;

pub const Error = error{
    /// A credential holds a byte its mechanism cannot carry: a NUL in PLAIN
    /// (it would forge a field separator), an empty authentication identity
    /// or password, or a trace over 255 characters.
    InvalidCredential,
    /// The peer's message is not one this mechanism defines.
    MalformedMessage,
};

/// 1 when `x == 0`, else 0, without a branch.
inline fn isZero(x: u8) u8 {
    return @intCast((@as(u16, x) -% 1) >> 15);
}

/// No NUL anywhere in `s`; one verdict per call.
fn checkNoNul(s: []const u8) Error!void {
    var bad: u8 = 0;
    for (s) |c| bad |= isZero(c);
    if (bad != 0) return error.InvalidCredential;
}

pub const plain = struct {
    pub const name = "PLAIN";

    /// `authzid NUL authcid NUL passwd` (RFC 4616 §2); `authzid` empty means
    /// "act as `authcid`".
    pub fn response(w: *Writer, authzid: []const u8, authcid: []const u8, passwd: []const u8) (Error || Writer.Error)!void {
        try checkNoNul(authzid);
        try checkNoNul(authcid);
        try checkNoNul(passwd);
        if (authcid.len == 0 or passwd.len == 0) return error.InvalidCredential;
        try w.writeAll(authzid);
        try w.writeByte(0);
        try w.writeAll(authcid);
        try w.writeByte(0);
        try w.writeAll(passwd);
    }

    pub fn responseLen(authzid: []const u8, authcid: []const u8, passwd: []const u8) usize {
        return authzid.len + 1 + authcid.len + 1 + passwd.len;
    }

    pub const Message = struct {
        /// Empty when the client asked for none.
        authzid: []const u8,
        authcid: []const u8,
        passwd: []const u8,
    };

    /// Reads a PLAIN message (slices into `msg`): exactly two NULs, a
    /// non-empty authcid and password, UTF-8 throughout. Preparing the names
    /// and password (RFC 4616 §2: SASLprep, query profile) is the server's.
    pub fn parse(msg: []const u8) Error!Message {
        const a = std.mem.indexOfScalar(u8, msg, 0) orelse return error.MalformedMessage;
        const b = std.mem.indexOfScalarPos(u8, msg, a + 1, 0) orelse return error.MalformedMessage;
        if (std.mem.indexOfScalarPos(u8, msg, b + 1, 0) != null) return error.MalformedMessage;
        const m: Message = .{ .authzid = msg[0..a], .authcid = msg[a + 1 .. b], .passwd = msg[b + 1 ..] };
        if (m.authcid.len == 0 or m.passwd.len == 0) return error.MalformedMessage;
        if (!std.unicode.utf8ValidateSlice(msg)) return error.MalformedMessage;
        return m;
    }
};

pub const login = struct {
    pub const name = "LOGIN";

    /// LOGIN sends the user name, then the password, each as one message in
    /// answer to a server prompt; the order of the exchange is what counts
    /// (servers word the prompts differently).
    pub const Client = struct {
        user: []const u8,
        password: []const u8,
        step: u2 = 0,

        // secret-api-ok: stores the caller's password slice; no copy, no computation.
        pub fn init(user: []const u8, password: []const u8) Error!Client {
            try checkNoNul(user);
            try checkNoNul(password);
            return .{ .user = user, .password = password };
        }

        /// The answer to the next prompt: the user name, then the password;
        /// a third prompt is a malformed exchange.
        pub fn next(c: *Client) Error![]const u8 {
            defer c.step +|= 1;
            return switch (c.step) {
                0 => c.user,
                1 => c.password,
                else => error.MalformedMessage,
            };
        }
    };

    /// The prompts servers send ("Username:", "Password:"), raw.
    pub const username_prompt = "Username:";
    pub const password_prompt = "Password:";
};

pub const external = struct {
    pub const name = "EXTERNAL";

    /// The identity to act as, empty for "the one the channel authenticated"
    /// (RFC 4422 App. A).
    pub fn response(w: *Writer, authzid: []const u8) (Error || Writer.Error)!void {
        try checkNoNul(authzid);
        try w.writeAll(authzid);
    }

    pub fn parse(msg: []const u8) Error![]const u8 {
        if (std.mem.indexOfScalar(u8, msg, 0) != null) return error.MalformedMessage;
        if (!std.unicode.utf8ValidateSlice(msg)) return error.MalformedMessage;
        return msg;
    }
};

pub const anonymous = struct {
    pub const name = "ANONYMOUS";

    /// The trace (an e-mail address or any text, possibly empty), at most 255
    /// characters (RFC 4505 §2).
    pub fn response(w: *Writer, trace: []const u8) (Error || Writer.Error)!void {
        _ = try parse(trace);
        try w.writeAll(trace);
    }

    pub fn parse(msg: []const u8) Error![]const u8 {
        if (!std.unicode.utf8ValidateSlice(msg)) return error.MalformedMessage;
        const chars = std.unicode.utf8CountCodepoints(msg) catch return error.MalformedMessage;
        if (chars > 255 or std.mem.indexOfScalar(u8, msg, 0) != null) return error.MalformedMessage;
        return msg;
    }
};

const testing = std.testing;

fn write(buf: []u8, comptime f: anytype, args: anytype) ![]const u8 {
    var w: Writer = .fixed(buf);
    try @call(.auto, f, .{&w} ++ args);
    return w.buffered();
}

test "PLAIN: RFC 4616 §4's examples, both ways" {
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("\x00tim\x00tanstaaftanstaaf", try write(&buf, plain.response, .{ "", "tim", "tanstaaftanstaaf" }));
    try testing.expectEqualStrings("Ursel\x00Kurt\x00xipj3plmq", try write(&buf, plain.response, .{ "Ursel", "Kurt", "xipj3plmq" }));
    try testing.expectEqual(plain.responseLen("Ursel", "Kurt", "xipj3plmq"), "Ursel\x00Kurt\x00xipj3plmq".len);
    const m = try plain.parse("Ursel\x00Kurt\x00xipj3plmq");
    try testing.expectEqualStrings("Ursel", m.authzid);
    try testing.expectEqualStrings("Kurt", m.authcid);
    try testing.expectEqualStrings("xipj3plmq", m.passwd);
}

test "PLAIN: a NUL in any field, or an empty authcid or password, is refused" {
    var buf: [64]u8 = undefined;
    try testing.expectError(error.InvalidCredential, write(&buf, plain.response, .{ "a\x00", "u", "p" }));
    try testing.expectError(error.InvalidCredential, write(&buf, plain.response, .{ "", "u\x00v", "p" }));
    try testing.expectError(error.InvalidCredential, write(&buf, plain.response, .{ "", "u", "p\x00w" }));
    try testing.expectError(error.InvalidCredential, write(&buf, plain.response, .{ "", "", "p" }));
    try testing.expectError(error.InvalidCredential, write(&buf, plain.response, .{ "", "u", "" }));
    for ([_][]const u8{ "", "u\x00p", "\x00\x00p", "\x00u\x00", "a\x00u\x00p\x00", "\x00u\x00\xff" }) |bad|
        try testing.expectError(error.MalformedMessage, plain.parse(bad));
    var short: [4]u8 = undefined;
    try testing.expectError(error.WriteFailed, write(&short, plain.response, .{ "", "user", "pw" }));
}

test "LOGIN: the user name, then the password, then nothing" {
    var c = try login.Client.init("tim", "secret");
    try testing.expectEqualStrings("tim", try c.next());
    try testing.expectEqualStrings("secret", try c.next());
    try testing.expectError(error.MalformedMessage, c.next());
    try testing.expectError(error.MalformedMessage, c.next());
    try testing.expectError(error.InvalidCredential, login.Client.init("t\x00m", "x"));
}

test "EXTERNAL and ANONYMOUS" {
    var buf: [300]u8 = undefined;
    try testing.expectEqualStrings("", try write(&buf, external.response, .{""}));
    try testing.expectEqualStrings("admin", try external.parse("admin"));
    try testing.expectError(error.InvalidCredential, write(&buf, external.response, .{"a\x00"}));
    try testing.expectEqualStrings("sirhc", try write(&buf, anonymous.response, .{"sirhc"}));
    const max: [255]u8 = @splat('x');
    _ = try anonymous.parse(&max);
    const over: [256]u8 = @splat('x');
    try testing.expectError(error.MalformedMessage, anonymous.parse(&over));
    // 255 characters, not bytes.
    var accents: [255 * 2]u8 = undefined;
    for (0..255) |i| @memcpy(accents[2 * i ..][0..2], "\u{00e9}");
    try testing.expectEqual(@as(usize, 255 * 2), (try anonymous.parse(&accents)).len);
    var accents_over: [256 * 2]u8 = undefined;
    for (0..256) |i| @memcpy(accents_over[2 * i ..][0..2], "\u{00e9}");
    try testing.expectError(error.MalformedMessage, anonymous.parse(&accents_over));
}

test "LOGIN, EXTERNAL and ANONYMOUS refuse what their mechanism cannot carry" {
    // A NUL in the password, as in the user name.
    try testing.expectError(error.InvalidCredential, login.Client.init("tim", "pa\x00ss"));
    // EXTERNAL's authzid is UTF-8 (RFC 4422 App. A) without NUL.
    try testing.expectError(error.MalformedMessage, external.parse("ad\xffmin"));
    try testing.expectError(error.MalformedMessage, external.parse("ad\x00min"));
    // An ANONYMOUS trace over 255 characters, with a NUL or not UTF-8 is refused when it is written, too (RFC 4505 §2).
    var buf: [400]u8 = undefined;
    const over: [256]u8 = @splat('x');
    try testing.expectError(error.MalformedMessage, write(&buf, anonymous.response, .{@as([]const u8, &over)}));
    try testing.expectError(error.MalformedMessage, write(&buf, anonymous.response, .{"a\x00b"}));
    try testing.expectError(error.MalformedMessage, write(&buf, anonymous.response, .{"a\xffb"}));
    try testing.expectError(error.MalformedMessage, anonymous.parse("a\x00b"));
    try testing.expectError(error.MalformedMessage, anonymous.parse("a\xffb"));
}
