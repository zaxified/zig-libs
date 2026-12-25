// SPDX-License-Identifier: MIT

//! The private copy: a text in any supported encoding as UTF-8, a workbook
//! byte for byte, piece by piece into a file the caller owns. What is shown and
//! what is imported later is then the same, whatever happens to the original.

const std = @import("std");
const encoding = @import("encoding");
const root = @import("root.zig");

const Error = root.Error;

pub const Encoding = encoding.Decoder.Kind;

pub const Options = struct {
    /// Null to recognise: a byte-order mark, UTF-16 without one, UTF-8 valid
    /// over the whole file, else a code page.
    encoding: ?Encoding = null,
    /// The page of a text that is not UTF-8 and shows no sign of another.
    default_page: encoding.Encoding = .windows_1250,
    max_bytes: u64 = 100 << 20,
    diagnostics: ?*root.Diagnostics = null,
};

pub const Copy = struct {
    format: root.Layout.Format,
    /// What a text was decoded from; null for a workbook.
    encoding: ?Encoding = null,
    encoding_sure: root.Confidence = .given,
    /// Characters that are lost in the copy, each a U+FFFD there (one the file
    /// already had counts too).
    undecodable: u64 = 0,
    /// The line of the first one, 1-based.
    undecodable_line: ?u32 = null,
    /// Bytes of the copy.
    size: u64 = 0,
};

/// Two of these with their decoded texts are on the stack.
const piece = 16 * 1024;

/// Copy `input` into `output`, another file, which is cut to the copy's length. A text file
/// keeps its lines: line n of the copy is line n of the original (a file whose
/// lines end in carriage returns, as old Macs wrote them, gets line feeds, also
/// inside its quoted fields). On an error `output` is emptied, if it can be.
///
/// A cancel of the task ends the copy with `ReadFailed` or `WriteFailed`,
/// `output` emptied all the same, and the request stays pending
/// (`Io.recancel`): the task's next cancelation point gives `error.Canceled`.
pub fn copy(io: std.Io, input: std.Io.File, output: std.Io.File, options: Options) Error!Copy {
    var unused: root.Diagnostics = .{};
    const diag = options.diagnostics orelse &unused;
    diag.* = .{};
    // Half a copy would be read as a whole table.
    errdefer {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        output.setLength(io, 0) catch {};
    }
    const size = (input.stat(io) catch |e| return failed(io, e, error.ReadFailed)).size;
    if (size > options.max_bytes) {
        diag.limit = .file_size;
        return error.LimitExceeded;
    }

    var in: [piece]u8 = undefined;
    const head = in[0..try read(io, input, &in, 0)];
    var result: Copy = .{ .format = .text };
    if (isWorkbook(head)) {
        result.format = .workbook;
        var at: u64 = 0;
        while (true) {
            const n = try read(io, input, &in, at);
            if (n == 0) break;
            at += n;
            // The file may grow while it is read.
            if (at > options.max_bytes) {
                diag.limit = .file_size;
                return error.LimitExceeded;
            }
            output.writePositionalAll(io, in[0..n], at - n) catch |e| return failed(io, e, error.WriteFailed);
        }
        output.setLength(io, at) catch |e| return failed(io, e, error.WriteFailed);
        result.size = at;
        return result;
    }

    const bom = encoding.sniffBom32(head);
    if (options.encoding) |e| {
        result.encoding = e;
    } else if (bom) |b| {
        result.encoding = switch (b) {
            .utf8 => .{ .encoding = .utf8 },
            .utf16le => .{ .utf16 = .le },
            .utf16be => .{ .utf16 = .be },
            .utf32le => .{ .utf32 = .le },
            .utf32be => .{ .utf32 = .be },
        };
    } else if (try utf16Without(head)) |endian| {
        result.encoding = .{ .utf16 = endian };
        result.encoding_sure = .likely;
    } else {
        const seen = try scan(io, input, options.max_bytes);
        if (seen.utf8) {
            result.encoding = .{ .encoding = .utf8 };
            result.encoding_sure = .certain;
        } else if (seen.high_controls) {
            // ISO 8859-2 has only control characters in 0x80-0x9F.
            result.encoding = .{ .encoding = .windows_1250 };
            result.encoding_sure = .likely;
        } else if (seen.latin2) {
            result.encoding = .{ .encoding = .iso_8859_2 };
            result.encoding_sure = .likely;
        } else {
            result.encoding = .{ .encoding = options.default_page };
            result.encoding_sure = .guess;
        }
    }

    var start: u64 = 0;
    if (bom) |b| {
        const fits = switch (result.encoding.?) {
            .encoding => |e| e == .utf8 and b == .utf8,
            .utf16 => |e| (e == .le and b == .utf16le) or (e == .be and b == .utf16be),
            .utf32 => |e| (e == .le and b == .utf32le) or (e == .be and b == .utf32be),
        };
        if (fits) start = b.len();
    }
    // Whether the lines end in carriage returns shows in the decoded text only:
    // such a file is decoded a second time.
    var mac_lines = false;
    var out: [piece * 3 + 8]u8 = undefined;
    while (true) {
        var decoder: encoding.Decoder = .init(result.encoding.?, .{});
        var ends: LineEnds = .{};
        var at = start;
        var line: u32 = 1;
        result.size = 0;
        result.undecodable = 0;
        result.undecodable_line = null;
        while (true) {
            const n = try read(io, input, &in, at);
            at += n;
            if (at > options.max_bytes) {
                diag.limit = .file_size;
                return error.LimitExceeded;
            }
            const last = n == 0;
            var done: usize = 0;
            while (true) {
                const p = decoder.decodeInto(in[done..n], &out, last);
                done += p.read;
                const text = out[0..p.written];
                // A NUL is in no text: this is some other kind of file.
                if (std.mem.findScalar(u8, text, 0)) |nul| {
                    ends.feed(text[0..nul]);
                    diag.row = if (!mac_lines and ends.carriageOnly())
                        1 +| ends.carriage
                    else
                        line +| @as(u32, @intCast(std.mem.countScalar(u8, text[0..nul], '\n')));
                    return error.NotATable;
                }
                if (mac_lines) std.mem.replaceScalar(u8, text, '\r', '\n') else ends.feed(text);
                var from: usize = 0;
                while (std.mem.findPos(u8, text, from, encoding.replacement_char)) |i| {
                    line +|= @intCast(std.mem.countScalar(u8, text[from..i], '\n'));
                    result.undecodable += 1;
                    if (result.undecodable_line == null) result.undecodable_line = line;
                    from = i + encoding.replacement_char.len;
                }
                line +|= @intCast(std.mem.countScalar(u8, text[from..], '\n'));
                output.writePositionalAll(io, text, result.size) catch |e| return failed(io, e, error.WriteFailed);
                result.size += text.len;
                if (p.status != .output_full) break;
            }
            if (last) break;
        }
        if (mac_lines or !ends.carriageOnly()) break;
        mac_lines = true;
    }
    output.setLength(io, result.size) catch |e| return failed(io, e, error.WriteFailed);
    return result;
}

/// What ends the lines of a text, outside its quoted fields. A quote opens one
/// only at the start of a field (after a line end or `;`, `,`, tab, `|`) and
/// closes it only before one of these, as the reader has it. The line ends of a
/// file written with line feeds are outside quoted fields, so it is never taken
/// for one with carriage returns.
const LineEnds = struct {
    state: enum { field_start, plain, quoted, quote_seen } = .field_start,
    feed_seen: bool = false,
    carriage: u32 = 0,
    /// Inside the quoted field that is open now; they count if it never closes.
    quoted_feed: bool = false,
    quoted_carriage: u32 = 0,

    fn feed(e: *LineEnds, text: []const u8) void {
        for (text) |c| {
            switch (e.state) {
                .quoted => {
                    if (c == '"') e.state = .quote_seen else e.inside(c);
                    continue;
                },
                .quote_seen => switch (c) {
                    '"' => {
                        e.state = .quoted;
                        continue;
                    },
                    ';', ',', '\t', '|', '\r', '\n' => {},
                    // A quote inside the field: it goes on.
                    else => {
                        e.state = .quoted;
                        continue;
                    },
                },
                .field_start => if (c == '"') {
                    e.state = .quoted;
                    e.quoted_feed = false;
                    e.quoted_carriage = 0;
                    continue;
                },
                .plain => {},
            }
            e.state = .field_start;
            switch (c) {
                '\r' => e.carriage +|= 1,
                '\n' => e.feed_seen = true,
                ';', ',', '\t', '|' => {},
                else => e.state = .plain,
            }
        }
    }

    fn inside(e: *LineEnds, c: u8) void {
        if (c == '\n') e.quoted_feed = true;
        if (c == '\r') e.quoted_carriage +|= 1;
    }

    fn carriageOnly(e: *const LineEnds) bool {
        const open = e.state == .quoted;
        if (e.feed_seen or (open and e.quoted_feed)) return false;
        return e.carriage != 0 or (open and e.quoted_carriage != 0);
    }
};

fn read(io: std.Io, file: std.Io.File, buf: []u8, at: u64) Error!usize {
    return file.readPositionalAll(io, buf, at) catch |e| failed(io, e, error.ReadFailed);
}

/// `as` for an `std.Io` call that failed with `e`. A cancel is delivered once
/// and `Error` has no name for it: it goes back to the task.
pub fn failed(io: std.Io, e: anyerror, as: Error) Error {
    if (e == error.Canceled) io.recancel();
    return as;
}

/// A zip archive, or what Excel wrote before it: the workbook reader tells
/// which of them it can read.
pub fn isWorkbook(head: []const u8) bool {
    if (std.mem.startsWith(u8, head, "PK\x03\x04") or std.mem.startsWith(u8, head, "PK\x05\x06")) return true;
    if (std.mem.startsWith(u8, head, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")) return true;
    // Excel 2 to 5: a BOF record without a container.
    return head.len >= 8 and head[0] == 0x09 and (head[1] == 0 or head[1] == 2 or head[1] == 4 or head[1] == 8) and
        head[2] >= 4 and head[2] <= 16 and head[3] == 0;
}

/// UTF-16 without a byte-order mark shows NULs in every other place only, as
/// long as most of its characters are Latin. NULs anywhere else: no text.
fn utf16Without(head: []const u8) error{NotATable}!?encoding.Utf16Endian {
    const window = head[0..@min(head.len, 4096)];
    var nuls: [2]usize = .{ 0, 0 };
    for (window, 0..) |b, i| if (b == 0) {
        nuls[i & 1] += 1;
    };
    if (nuls[0] == 0 and nuls[1] == 0) return null;
    const enough = @max(window.len / 8, 1);
    if (nuls[0] == 0 and nuls[1] >= enough) return .le;
    if (nuls[1] == 0 and nuls[0] >= enough) return .be;
    return error.NotATable;
}

const Seen = struct {
    utf8: bool = true,
    high_controls: bool = false,
    latin2: bool = false,
};

/// One pass over the whole file for what decides the encoding of a text
/// without a byte-order mark.
fn scan(io: std.Io, input: std.Io.File, max_bytes: u64) Error!Seen {
    var seen: Seen = .{};
    var check: encoding.Decoder = .init(.{ .encoding = .utf8 }, .{ .fatal = true });
    var in: [piece]u8 = undefined;
    var out: [piece * 3 + 8]u8 = undefined;
    var at: u64 = 0;
    while (at <= max_bytes) {
        const n = try read(io, input, &in, at);
        at += n;
        for (in[0..n]) |b| switch (b) {
            0x80...0x9f => seen.high_controls = true,
            0xa9, 0xab, 0xae, 0xb9, 0xbb, 0xbe => seen.latin2 = true,
            else => {},
        };
        var done: usize = 0;
        while (seen.utf8) {
            const p = check.decodeInto(in[done..n], &out, n == 0);
            done += p.read;
            if (p.status == .malformed) seen.utf8 = false;
            if (p.status != .output_full) break;
        }
        if (n == 0) break;
    }
    return seen;
}
