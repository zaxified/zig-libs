// SPDX-License-Identifier: MIT

//! A STATUS that says no, as an error by name and as a copy to look at.

const std = @import("std");
const wire = @import("wire.zig");

/// What a server may refuse a request with.
pub const RemoteError = error{
    /// SSH_FX_EOF where it is not simply the end of a listing or a download.
    EndOfFile,
    NoSuchFile,
    PermissionDenied,
    FileAlreadyExists,
    /// The disk is full, or the quota is.
    NoSpaceLeft,
    /// SSH_FX_OP_UNSUPPORTED.
    UnsupportedOperation,
    /// Any other code. In version 3 that is most of what can go wrong: a
    /// directory that is not empty, a target that exists, a full disk. The
    /// text says more, when the server sends one.
    RemoteFailure,
};

pub fn toError(code: wire.StatusCode) RemoteError {
    return switch (code) {
        .eof => error.EndOfFile,
        .no_such_file, .no_such_path => error.NoSuchFile,
        .permission_denied, .write_protect => error.PermissionDenied,
        .file_already_exists => error.FileAlreadyExists,
        .no_space_on_filesystem, .quota_exceeded => error.NoSpaceLeft,
        .op_unsupported => error.UnsupportedOperation,
        else => error.RemoteFailure,
    };
}

/// The server's words, copied: at most `max_text` octets of them.
pub const Refusal = struct {
    code: wire.StatusCode = .ok,
    len: u16 = 0,
    buffer: [max_text]u8 = undefined,

    pub const max_text = 256;

    pub fn from(status: wire.Status) Refusal {
        const n: usize = @min(status.message.len, max_text);
        var r: Refusal = .{ .code = status.code, .len = @intCast(n) };
        @memcpy(r.buffer[0..n], status.message[0..n]);
        return r;
    }

    /// As the server sent it: it may hold anything, terminal control sequences
    /// too. `{f}` prints it without them.
    pub fn text(r: *const Refusal) []const u8 {
        return r.buffer[0..@min(r.len, max_text)];
    }

    pub fn toError(r: *const Refusal) RemoteError {
        return @import("refusal.zig").toError(r.code);
    }

    /// The code's name and the text, everything but printable ASCII escaped.
    pub fn format(r: *const Refusal, w: *std.Io.Writer) std.Io.Writer.Error!void {
        if (std.enums.tagName(wire.StatusCode, r.code)) |name|
            try w.writeAll(name)
        else
            try w.print("status {d}", .{@backingInt(r.code)});
        if (r.len != 0) try w.print(": {f}", .{std.ascii.hexEscape(r.text(), .lower)});
    }
};

test "codes by name; the ones a version 3 server has no business sending too" {
    const testing = std.testing;
    try testing.expectEqual(error.NoSuchFile, toError(.no_such_file));
    try testing.expectEqual(error.PermissionDenied, toError(.permission_denied));
    try testing.expectEqual(error.EndOfFile, toError(.eof));
    try testing.expectEqual(error.UnsupportedOperation, toError(.op_unsupported));
    try testing.expectEqual(error.FileAlreadyExists, toError(.file_already_exists));
    try testing.expectEqual(error.NoSpaceLeft, toError(.quota_exceeded));
    try testing.expectEqual(error.RemoteFailure, toError(.failure));
    try testing.expectEqual(error.RemoteFailure, toError(@fromBackingInt(4711)));
}

test "a refusal keeps 256 octets of the text and prints no control characters" {
    const testing = std.testing;
    const long: [300]u8 = @splat('x');
    try testing.expectEqual(@as(usize, 256), Refusal.from(.{ .code = .failure, .message = &long }).text().len);
    const evil: Refusal = .from(.{ .code = .failure, .message = "no\x1b[2J" });
    try testing.expectEqualStrings("no\x1b[2J", evil.text());
    try testing.expectFmt("failure: no\\x1b[2J", "{f}", .{&evil});
    const plain: Refusal = .from(.{ .code = @fromBackingInt(99) });
    try testing.expectFmt("status 99", "{f}", .{&plain});
}
