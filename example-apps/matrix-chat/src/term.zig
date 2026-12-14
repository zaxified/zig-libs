//! The terminal: text that scrolls up, and one line at the bottom where the
//! user types. Without a terminal (a pipe, a script) it is plain lines both ways.

const std = @import("std");
const unitext = @import("unitext");

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const linux = std.os.linux;

// ── the mode of the terminal ────────────────────────────────────────────────

var saved: ?std.posix.termios = null;
var taken: std.atomic.Value(bool) = .init(false);

/// Every way out goes through here: a normal exit, a signal, a panic.
pub fn restore() void {
    if (!taken.swap(false, .acq_rel)) return;
    if (saved) |t| std.posix.tcsetattr(0, .FLUSH, t) catch {};
}

/// Keys arrive one by one and unseen; `Screen` draws what is typed.
pub fn take() !void {
    const original = try std.posix.tcgetattr(0);
    var raw = original;
    raw.lflag.ICANON = false;
    raw.lflag.ECHO = false;
    raw.lflag.IEXTEN = false;
    raw.lflag.ISIG = false; // Ctrl-C is a key: it empties the line first
    raw.iflag.IXON = false;
    raw.iflag.ICRNL = false;
    raw.cc[@backingInt(linux.V.MIN)] = 1;
    raw.cc[@backingInt(linux.V.TIME)] = 0;
    saved = original;
    taken.store(true, .release);
    try std.posix.tcsetattr(0, .FLUSH, raw);
    for ([_]linux.SIG{ .TERM, .HUP }) |sig| {
        const act: linux.Sigaction = .{ .handler = .{ .handler = onSignal }, .mask = linux.sigemptyset(), .flags = 0 };
        _ = linux.sigaction(sig, &act, null);
    }
}

/// Nothing is lost by ending here: the store is in order after every step.
fn onSignal(_: linux.SIG) callconv(.c) void {
    restore();
    linux.exit_group(1);
}

// ── text from other people ──────────────────────────────────────────────────

/// Writes text that somebody else wrote: no control characters (they steer the
/// terminal), no invisible ones that turn the direction of the line around. A
/// line break goes on indented, so that nobody can fake another line of the chat.
pub const Clean = struct {
    text: []const u8,
    /// Null: line breaks become spaces.
    indent: ?usize = null,

    pub fn format(c: Clean, w: *Writer) Writer.Error!void {
        var i: usize = 0;
        while (i < c.text.len) {
            const n = std.unicode.utf8ByteSequenceLength(c.text[i]) catch 0;
            const end = @min(i + n, c.text.len);
            const bytes = c.text[i..end];
            const cp = (if (n == 0) error.NotUtf8 else std.unicode.utf8Decode(bytes)) catch {
                try w.writeAll("\u{fffd}");
                i += 1;
                continue;
            };
            i = end;
            if (cp == '\n') {
                if (c.indent) |spaces| {
                    try w.writeByte('\n');
                    try w.splatByteAll(' ', spaces);
                } else try w.writeByte(' ');
            } else if (cp == '\t') {
                try w.writeByte(' ');
            } else if (shown(cp)) try w.writeAll(bytes);
        }
    }
};

fn shown(cp: u21) bool {
    return switch (unitext.generalCategory(cp)) {
        .Cc, .Zl, .Zp => false,
        // Joiners belong to emoji and to several scripts.
        .Cf => cp == 0x200c or cp == 0x200d,
        else => true,
    };
}

/// Columns a character takes; close enough for one line of input.
fn columns(cp: u21) usize {
    if (unitext.combiningClass(cp) != 0) return 0;
    return switch (unitext.eastAsianWidth(cp)) {
        .w, .f => 2,
        else => 1,
    };
}

fn width(text: []const u8) usize {
    var n: usize = 0;
    var i: usize = 0;
    while (i < text.len) {
        const len = std.unicode.utf8ByteSequenceLength(text[i]) catch return text.len;
        if (i + len > text.len) return n + 1; // the rest of it is still on the way
        n += columns(std.unicode.utf8Decode(text[i..][0..len]) catch return text.len);
        i += len;
    }
    return n;
}

// ── the screen ──────────────────────────────────────────────────────────────

pub const Screen = struct {
    gpa: Allocator,
    out: *Writer,
    tty: bool,
    /// What the line is for. Borrowed.
    prompt: []const u8 = "> ",
    /// A secret is being typed: shown as nothing at all.
    hidden: bool = false,
    /// Bytes from the keyboard that were not looked at yet.
    raw: std.ArrayList(u8) = .empty,
    /// The line so far.
    line: std.ArrayList(u8) = .empty,
    /// The last whole line, what `next` returned.
    done: std.ArrayList(u8) = .empty,

    pub const Input = union(enum) { line: []const u8, quit };

    /// `gpa` should wipe what it frees: passwords go through here.
    pub fn deinit(s: *Screen) void {
        s.raw.deinit(s.gpa);
        s.line.deinit(s.gpa);
        s.done.deinit(s.gpa);
        s.* = undefined;
    }

    /// One line (or more) of output, above the line being typed.
    pub fn print(s: *Screen, comptime fmt: []const u8, args: anytype) Writer.Error!void {
        try s.begin();
        try s.out.print(fmt ++ "\n", args);
        try s.end();
    }

    /// Between `begin` and `end` whole lines go to `out`.
    pub fn begin(s: *Screen) Writer.Error!void {
        if (s.tty) try s.out.writeAll("\r\x1b[K");
    }

    pub fn end(s: *Screen) Writer.Error!void {
        try s.draw();
    }

    pub fn draw(s: *Screen) Writer.Error!void {
        if (s.tty) {
            try s.out.writeAll("\r\x1b[K");
            const clean: Clean = .{ .text = s.prompt };
            try s.out.print("{f}", .{clean});
            if (!s.hidden) {
                // A line that does not fit shows its end.
                const room = @max(8, terminalWidth() -| width(s.prompt) -| 1);
                var from: usize = 0;
                while (width(s.line.items[from..]) > room) from += std.unicode.utf8ByteSequenceLength(s.line.items[from]) catch 1;
                try s.out.print("{f}", .{Clean{ .text = s.line.items[@min(from, s.line.items.len)..] }});
            }
        }
        try s.out.flush();
    }

    pub fn feed(s: *Screen, bytes: []const u8) Allocator.Error!void {
        try s.raw.appendSlice(s.gpa, bytes);
    }

    /// The next whole line, good until the next call; null: not typed yet.
    pub fn next(s: *Screen) Allocator.Error!?Input {
        const raw = s.raw.items;
        var i: usize = 0;
        defer s.drop(i);
        while (i < raw.len) {
            const c = raw[i];
            if (!s.tty) {
                i += 1;
                if (c == '\n') return .{ .line = try s.finish() };
                try s.line.append(s.gpa, c);
                continue;
            }
            switch (c) {
                '\r', '\n' => {
                    i += 1;
                    return .{ .line = try s.finish() };
                },
                0x7f, 0x08 => s.backspace(),
                0x15 => s.line.clearRetainingCapacity(), // Ctrl-U
                0x17 => { // Ctrl-W
                    while (std.mem.endsWith(u8, s.line.items, " ")) s.backspace();
                    while (s.line.items.len != 0 and !std.mem.endsWith(u8, s.line.items, " ")) s.backspace();
                },
                0x03 => if (s.line.items.len == 0) return .quit else s.line.clearRetainingCapacity(),
                0x04 => if (s.line.items.len == 0) return .quit,
                0x1b => {
                    i += escape(raw[i..]) orelse return null;
                    continue;
                },
                0...0x02, 0x05...0x07, 0x09, 0x0b, 0x0c, 0x0e...0x14, 0x16, 0x18...0x1a, 0x1c...0x1f => {},
                else => try s.line.append(s.gpa, c),
            }
            i += 1;
        }
        return null;
    }

    fn drop(s: *Screen, n: usize) void {
        const left = s.raw.items.len - n;
        std.mem.copyForwards(u8, s.raw.items[0..left], s.raw.items[n..]);
        std.crypto.secureZero(u8, s.raw.items[left..]);
        s.raw.items.len = left;
    }

    fn finish(s: *Screen) Allocator.Error![]const u8 {
        s.wipeDone();
        std.mem.swap(std.ArrayList(u8), &s.line, &s.done);
        s.line.clearRetainingCapacity();
        return std.mem.trimEnd(u8, s.done.items, "\r");
    }

    /// Forget the line `next` returned; for one that was a secret.
    pub fn wipeDone(s: *Screen) void {
        std.crypto.secureZero(u8, s.done.allocatedSlice());
        s.done.clearRetainingCapacity();
    }

    fn backspace(s: *Screen) void {
        while (s.line.pop()) |c| if (c & 0xc0 != 0x80) return;
    }

    /// Length of the key sequence `raw` begins with, null when its end is not
    /// here yet. Arrows and their like do nothing.
    fn escape(raw: []const u8) ?usize {
        if (raw.len < 2) return null;
        if (raw[1] != '[' and raw[1] != 'O') return 1;
        for (raw[2..], 3..) |c, n| if (c >= 0x40 and c <= 0x7e) return n;
        return null;
    }
};

fn terminalWidth() usize {
    var ws: std.posix.winsize = undefined;
    const rc = linux.ioctl(1, linux.T.IOCGWINSZ, @intFromPtr(&ws));
    return if (linux.errno(rc) != .SUCCESS or ws.col == 0) 80 else ws.col;
}

const testing = std.testing;

fn expectClean(want: []const u8, c: Clean) !void {
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings(want, try std.mem.print(&buf, "{f}", .{c}));
}

test "other people's text cannot steer the terminal or fake a line" {
    try expectClean("a[2Jb", .{ .text = "a\x1b[2J\x07b\x7f" });
    try expectClean("evil", .{ .text = "ev\u{202e}il\u{2066}\u{200b}" });
    try expectClean("x\n   12:00 bob: yes", .{ .text = "x\r\n12:00 bob: yes", .indent = 3 });
    try expectClean("x y z", .{ .text = "x\ny\tz" });
    try expectClean("\u{fffd}\u{fffd}ok", .{ .text = "\xff\xc3ok" });
    try expectClean("👩‍👧 é", .{ .text = "👩‍👧 é" });
}

fn expectLine(s: *Screen, want: ?[]const u8) !void {
    const got = try s.next();
    if (want) |w| try testing.expectEqualStrings(w, got.?.line) else try testing.expectEqual(null, got);
}

test "the line editor" {
    var out: Writer.Discarding = .init(&.{});
    var s: Screen = .{ .gpa = testing.allocator, .out = &out.writer, .tty = true };
    defer s.deinit();
    try s.feed("hellp\x7fo wörld\x17v\x1b[D\x1b[3~ětě\x7f\x7f\r/next\r");
    try expectLine(&s, "hello vě");
    try expectLine(&s, "/next");
    try expectLine(&s, null);
    try s.feed("gone\x15kept\x1b");
    try expectLine(&s, null);
    try s.feed("[");
    try expectLine(&s, null);
    try s.feed("A\r");
    try expectLine(&s, "kept");
    try s.feed("some\x03\x03");
    try testing.expectEqual(.quit, std.meta.activeTag((try s.next()).?));
    try s.feed("\x04");
    try testing.expectEqual(.quit, std.meta.activeTag((try s.next()).?));
}

test "bytes that are no text are measured too" {
    for ([_][]const u8{ "a\xc3(", "\xff", "\xed\xa0\x80", "\xc3" }) |bytes| _ = width(bytes);
    try testing.expectEqual(5, width("a👋é\u{301}b"));
}

test "lines from a pipe are taken as they are" {
    var out: Writer.Discarding = .init(&.{});
    var s: Screen = .{ .gpa = testing.allocator, .out = &out.writer, .tty = false };
    defer s.deinit();
    try s.feed("one\r\ntw");
    try expectLine(&s, "one");
    try expectLine(&s, null);
    try s.feed("o\n\n");
    try expectLine(&s, "two");
    try expectLine(&s, "");
    try expectLine(&s, null);
}
