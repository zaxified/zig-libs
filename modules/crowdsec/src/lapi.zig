// SPDX-License-Identifier: MIT

//! What every request to a CrowdSec daemon has in common: its URL, its failures, and that it follows no redirect.

const std = @import("std");
const http = @import("http");

pub const Error = error{
    /// Nobody answered: no connection, a broken one, or no answer in time.
    Unreachable,
    /// The key or the password is not one the daemon knows.
    Denied,
    /// An answer with a status that is none of a success.
    UnexpectedStatus,
    /// What was answered is not what a daemon says.
    Malformed,
    OutOfMemory,
    Canceled,
};

/// `text` without the slashes at its end, or null if it is no URL requests can go to.
pub fn baseOf(text: []const u8) ?[]const u8 {
    const url = http.Url.parse(text) catch return null;
    if (url.host.len == 0) return null;
    if (std.mem.findAny(u8, text, "?#") != null) return null;
    return std.mem.trimEnd(u8, text, "/");
}

/// Whether `text` can be the value of a header: a key with a line end in it would be two headers.
pub fn isHeaderValue(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |c| if (c <= ' ' or c >= 0x7f) return false;
    return true;
}

pub fn failureOf(err: http.Client.Error) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.MalformedResponse, error.UnsupportedHttpVersion, error.HeadTooLarge, error.CorruptGzip => error.Malformed,
        else => error.Unreachable,
    };
}

/// A request whose answer is its status. A daemon never redirects, and a key must not go elsewhere.
pub fn post(client: *http.Client, url: []const u8, headers: []const http.Header, body: []const u8) Error!u16 {
    var res = client.request(.post, url, .{
        .headers = headers,
        .body = body,
        .follow_redirects = false,
        .body_read_timeout_ms = 10_000,
    }) catch |err| return failureOf(err);
    defer res.deinit();
    // A connection whose answer was read can be used again.
    if (res.reader().discardShort(64 * 1024)) |_| {} else |_| if (res.readFailure() == error.Canceled) return error.Canceled;
    return res.status;
}

/// For a value in a query.
pub fn writeEscaped(w: *std.Io.Writer, text: []const u8) std.Io.Writer.Error!void {
    for (text) |c| switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '-', '.', '_', '~', ',' => try w.writeByte(c),
        else => try w.print("%{X:0>2}", .{c}),
    };
}

const testing = std.testing;

test "the URL of a daemon" {
    try testing.expectEqualStrings("http://127.0.0.1:8080", baseOf("http://127.0.0.1:8080").?);
    try testing.expectEqualStrings("http://127.0.0.1:8080", baseOf("http://127.0.0.1:8080//").?);
    try testing.expectEqualStrings("https://lapi.example/crowdsec", baseOf("https://lapi.example/crowdsec/").?);
    for ([_][]const u8{ "", "127.0.0.1:8080", "ftp://127.0.0.1/", "http://", "http://a/?x=1", "http://a/#x", "http://a b/" }) |bad|
        try testing.expectEqual(null, baseOf(bad));
}

test "a key that would be two headers is none" {
    try testing.expect(isHeaderValue("qzGpS+/x=="));
    for ([_][]const u8{ "", "a b", "a\r\nX: y", "a\n", "a\x00", "a\x7f", "\u{e9}" }) |bad| try testing.expect(!isHeaderValue(bad));
}

test "a value in a query is one value" {
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeEscaped(&w, "lists:a,b c&d=1+%\u{e9}");
    try testing.expectEqualStrings("lists%3Aa,b%20c%26d%3D1%2B%25%C3%A9", w.buffered());
}
