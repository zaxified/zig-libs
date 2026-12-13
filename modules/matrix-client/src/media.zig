// SPDX-License-Identifier: MIT

//! What a media answer says about itself (client-server API v1.11, "Content
//! repository"), read so that nothing in it can do harm: the server and the
//! uploader wrote these headers, not the user.

const std = @import("std");
const http = @import("http");

const Allocator = std.mem.Allocator;

pub const octet_stream = "application/octet-stream";

/// The longest file name taken, in bytes: what file systems allow.
pub const max_file_name = 255;

pub const Disposition = enum { @"inline", attachment };

pub const Content = struct {
    /// `type/subtype` in lower case, without parameters. `application/octet-stream`
    /// when the server gave none, or one that is no media type.
    content_type: []const u8,
    /// What the server says. Anything but `inline` is `attachment`, and so is
    /// no header.
    disposition: Disposition,
    /// A suggestion from the uploader, safe as a single path component: no
    /// directory, no control or direction-changing character, valid UTF-8, at
    /// most `max_file_name` bytes, not `.` or `..`. Null when there is none or
    /// it was not safe. It may still not suit a file system's own rules.
    file_name: ?[]const u8,
    /// Bytes written to the caller's writer.
    size: u64,

    /// Whether to show it in place: the server said `inline` and the type is one
    /// of those the specification lists as unable to run code. A client does not
    /// rely on `inline` alone.
    pub fn showable(c: Content) bool {
        return c.disposition == .@"inline" and isInlineType(c.content_type);
    }
};

/// The types the specification allows a server to serve inline ("Serving
/// inline content").
pub const inline_types = [_][]const u8{
    "text/css",     "text/plain", "text/csv",    "application/json", "application/ld+json",
    "image/jpeg",   "image/gif",  "image/png",   "image/apng",       "image/webp",
    "image/avif",   "video/mp4",  "video/webm",  "video/ogg",        "video/quicktime",
    "audio/mp4",    "audio/webm", "audio/aac",   "audio/mpeg",       "audio/ogg",
    "audio/wave",   "audio/wav",  "audio/x-wav", "audio/x-pn-wav",   "audio/flac",
    "audio/x-flac",
};

/// `content_type` as `Content.content_type` has it (lower case, no parameters).
pub fn isInlineType(content_type: []const u8) bool {
    for (inline_types) |t| if (std.mem.eql(u8, t, content_type)) return true;
    return false;
}

/// The media type of a `Content-Type` value, as `Content.content_type`.
pub fn contentType(arena: Allocator, header: ?[]const u8) Allocator.Error![]const u8 {
    const value = header orelse return octet_stream;
    const mt = http.body.checkMediaType(value).media_type;
    // `type/subtype`: a bare token is no media type here.
    if (std.mem.findScalar(u8, mt, '/') == null) return octet_stream;
    return std.ascii.allocLowerString(arena, mt);
}

pub const Disposed = struct { disposition: Disposition, file_name: ?[]const u8 };

/// A `Content-Disposition` value: `inline` or `attachment`, with a file name
/// from `filename*` (RFC 8187, UTF-8 only) or else `filename`. A header with a
/// parameter given twice with two values, or a malformed one, gives no name.
pub fn disposition(arena: Allocator, header: ?[]const u8) Allocator.Error!Disposed {
    const value = header orelse return .{ .disposition = .attachment, .file_name = null };
    const check = http.body.checkMediaType(value);
    const kind: Disposition = if (std.ascii.eqlIgnoreCase(check.media_type, "inline")) .@"inline" else .attachment;
    if (!check.clean) return .{ .disposition = kind, .file_name = null };
    const ct = http.body.ContentType.parse(value) orelse return .{ .disposition = kind, .file_name = null };
    if (ct.param("filename*")) |ext| {
        if (try extendedValue(arena, ext)) |decoded| {
            if (try safeFileName(arena, decoded)) |name| return .{ .disposition = kind, .file_name = name };
        }
    }
    if (ct.param("filename")) |plain| {
        const buf = try arena.dupe(u8, plain);
        const text = if (http.body.isQuotedValue(ct.params_section, plain)) http.body.unescapeQuoted(buf) else buf;
        return .{ .disposition = kind, .file_name = try safeFileName(arena, text) };
    }
    return .{ .disposition = kind, .file_name = null };
}

/// `charset'language'percent-encoded`, UTF-8 only; the text decoded.
fn extendedValue(arena: Allocator, ext: []const u8) Allocator.Error!?[]const u8 {
    const first = std.mem.findScalar(u8, ext, '\'') orelse return null;
    if (!std.ascii.eqlIgnoreCase(ext[0..first], "utf-8")) return null;
    const second = std.mem.findScalarPos(u8, ext, first + 1, '\'') orelse return null;
    const encoded = ext[second + 1 ..];
    const out = try arena.alloc(u8, encoded.len);
    var n: usize = 0;
    var i: usize = 0;
    while (i < encoded.len) : (i += 1) {
        if (encoded[i] != '%') {
            out[n] = encoded[i];
        } else {
            if (i + 2 >= encoded.len) return null;
            const hi = std.fmt.charToDigit(encoded[i + 1], 16) catch return null;
            const lo = std.fmt.charToDigit(encoded[i + 2], 16) catch return null;
            out[n] = hi * 16 + lo;
            i += 2;
        }
        n += 1;
    }
    return out[0..n];
}

/// `raw` as one safe path component (see `Content.file_name`), or null.
pub fn safeFileName(arena: Allocator, raw: []const u8) Allocator.Error!?[]const u8 {
    if (!std.unicode.utf8ValidateSlice(raw)) return null;
    // Only what follows the last separator: `../../etc/passwd` is `passwd`.
    var start: usize = 0;
    for (raw, 0..) |c, i| if (c == '/' or c == '\\') {
        start = i + 1;
    };
    const name = raw[start..];
    if (name.len == 0 or name.len > max_file_name) return null;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return null;
    var it = (std.unicode.Utf8View.init(name) catch return null).iterator();
    while (it.nextCodepoint()) |cp| switch (cp) {
        // Controls (also C1), and the marks that reorder text: "gpj.exe" shown as "exe.jpg".
        0...0x1f, 0x7f...0x9f, 0x61c, 0x200e, 0x200f, 0x202a...0x202e, 0x2066...0x2069 => return null,
        else => {},
    };
    return try arena.dupe(u8, name);
}
