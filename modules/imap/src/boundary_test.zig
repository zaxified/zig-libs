// SPDX-License-Identifier: MIT
//! Boundary tests found by the 2026-12 whole-module mutation run: limits and
//! framing of the wire decoder (read through readers that hand out one or a
//! few bytes per fill, so the unbuffered paths run), literal and quoting
//! choices of the encoder, response dispatch, and the client's state machine.
//! Expected values come from RFC 9051 / RFC 3501 / RFC 7888 (LITERAL- is
//! 4096 octets), from the grammar productions, or from arithmetic by hand.

const std = @import("std");
const testing = std.testing;
const imap = @import("root.zig");
const wire = imap.wire;
const command = imap.command;
const response = imap.response;
const client = imap.client;
const search = imap.search;
const utf7 = imap.utf7;

/// A reader that yields at most `chunk` bytes per fill, so the decoder's
/// buffered window ends in the middle of the input.
const Chunked = struct {
    src: []const u8,
    pos: usize = 0,
    chunk: usize,
    r: std.Io.Reader,

    fn init(self: *Chunked, src: []const u8, chunk: usize, buf: []u8) void {
        self.* = .{ .src = src, .chunk = chunk, .r = .{
            .vtable = &.{ .stream = stream },
            .buffer = buf,
            .seek = 0,
            .end = 0,
        } };
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *Chunked = @fieldParentPtr("r", r);
        if (self.pos >= self.src.len) return error.EndOfStream;
        const n = @min(self.chunk, self.src.len - self.pos, @backingInt(limit));
        try w.writeAll(self.src[self.pos..][0..n]);
        self.pos += n;
        return n;
    }
};

test "quoted: escapes and closing quote are found when the reader delivers one byte at a time" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var buf: [16]u8 = undefined;
    var c: Chunked = undefined;
    c.init("\"a\\\"b\\\\c\" rest", 1, &buf);
    var d = wire.Decoder.init(arena.allocator(), &c.r, .{});
    try testing.expectEqualStrings("a\"b\\c", (try d.quoted()).?);
    try testing.expect(try d.sp());
}

test "quoted: a plain run whose window ends before the closing quote loses no byte" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var buf: [16]u8 = undefined;
    var c: Chunked = undefined;
    c.init("\"abcdefghij\"", 3, &buf);
    var d = wire.Decoder.init(arena.allocator(), &c.r, .{});
    try testing.expectEqualStrings("abcdefghij", (try d.quoted()).?);
}

test "line budget: every byte taken one at a time is charged (atom, quoted run, quoted escape)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var buf: [16]u8 = undefined;
    // atom of 8 bytes, budget 4
    var c: Chunked = undefined;
    c.init("abcdefgh ", 1, &buf);
    var d = wire.Decoder.init(arena.allocator(), &c.r, .{ .max_line = 4 });
    try testing.expectError(error.LineTooLong, d.atom());
    // quoted string of 8 bytes, budget 4
    c.init("\"abcdefgh\"", 1, &buf);
    d = wire.Decoder.init(arena.allocator(), &c.r, .{ .max_line = 4 });
    try testing.expectError(error.LineTooLong, d.quoted());
    // `"` + three escape pairs (6) + closing `"` = 8 bytes against a budget of 7
    c.init("\"\\a\\a\\a\"", 1, &buf);
    d = wire.Decoder.init(arena.allocator(), &c.r, .{ .max_line = 7 });
    try testing.expectError(error.LineTooLong, d.quoted());
    // and with a budget of 8 it is exactly enough
    c.init("\"\\a\\a\\a\"", 1, &buf);
    d = wire.Decoder.init(arena.allocator(), &c.r, .{ .max_line = 8 });
    try testing.expectEqualStrings("aaa", (try d.quoted()).?);
}

test "wire: literal header grammar, number overflow, list state, nesting bookkeeping, CRLF tolerance" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // `{}` and `{x}` carry no number
    var r1 = std.Io.Reader.fixed("{}\r\nxx");
    var d1 = wire.Decoder.init(a, &r1, .{});
    try testing.expectError(error.BadNumber, d1.literal());
    var r2 = std.Io.Reader.fixed("{x}\r\nxx");
    var d2 = wire.Decoder.init(a, &r2, .{});
    try testing.expectError(error.BadNumber, d2.literal());
    // number64: i64 max is accepted, one more is not
    var r3 = std.Io.Reader.fixed("9223372036854775807 ");
    var d3 = wire.Decoder.init(a, &r3, .{});
    try testing.expectEqual(@as(?i64, 9223372036854775807), try d3.number64());
    var r4 = std.Io.Reader.fixed("9223372036854775808 ");
    var d4 = wire.Decoder.init(a, &r4, .{});
    try testing.expectError(error.BadNumber, d4.number64());
    // number: u32 max is accepted, one more is not
    var r5 = std.Io.Reader.fixed("4294967296 ");
    var d5 = wire.Decoder.init(a, &r5, .{});
    try testing.expectError(error.BadNumber, d5.number());
    // an exhausted list keeps answering false
    var r6 = std.Io.Reader.fixed("() x");
    var d6 = wire.Decoder.init(a, &r6, .{});
    var it = try d6.expectList();
    try testing.expect(!(try it.next()));
    try testing.expect(!(try it.next()));
    try testing.expectEqual(@as(usize, 0), d6.depth);
    // a list refused for depth gives its slot back: max_depth 3 allows 2 open lists
    var r7 = std.Io.Reader.fixed("(((");
    var d7 = wire.Decoder.init(a, &r7, .{ .max_depth = 3 });
    _ = try d7.expectList();
    _ = try d7.expectList();
    try testing.expectError(error.DepthExceeded, d7.expectList());
    try testing.expectEqual(@as(usize, 2), d7.depth);
    // CRLF with the tolerated leading space (module doc: go-imap issue 540)
    var r8 = std.Io.Reader.fixed(" \r\n");
    var d8 = wire.Decoder.init(a, &r8, .{});
    try testing.expect(try d8.crlf());
}

test "command: a quoted string is used up to 4096 bytes, a literal beyond; NUL, CR and LF force a literal" {
    const gpa = testing.allocator;
    var big: [4097]u8 = undefined;
    @memset(&big, 'x');
    var out: [8192]u8 = undefined;
    // 4096: quoted
    var w = std.Io.Writer.fixed(&out);
    var e = command.Encoder.init(gpa, &w, .{});
    try e.string(big[0..4096]);
    try testing.expectEqual(@as(usize, 4098), w.buffered().len);
    try testing.expectEqual(@as(u8, '"'), w.buffered()[0]);
    // 4097: a literal, which here needs the LITERAL+ form to avoid a wait
    w = std.Io.Writer.fixed(&out);
    e = command.Encoder.init(gpa, &w, .{ .literal_plus = true });
    try e.string(big[0..4097]);
    try testing.expect(std.mem.startsWith(u8, w.buffered(), "{4097+}\r\n"));
    // each of NUL, CR, LF alone goes as a literal, never inside quotes
    for ([_][]const u8{ "a\x00b", "a\rb", "a\nb" }) |s| {
        w = std.Io.Writer.fixed(&out);
        e = command.Encoder.init(gpa, &w, .{ .literal_plus = true });
        try e.string(s);
        try testing.expectEqualStrings("{3+}\r\n", w.buffered()[0..6]);
        try testing.expectEqualStrings(s, w.buffered()[6..]);
    }
}

test "command: LITERAL- covers exactly 4096 octets (RFC 7888 s4); LITERAL+ any size; none needs a callback" {
    const gpa = testing.allocator;
    var big: [4097]u8 = undefined;
    @memset(&big, 'x');
    var out: [8192]u8 = undefined;
    var w = std.Io.Writer.fixed(&out);
    var e = command.Encoder.init(gpa, &w, .{ .literal_minus = true });
    try e.literal(big[0..4096]);
    try testing.expect(std.mem.startsWith(u8, w.buffered(), "{4096+}\r\n"));
    w = std.Io.Writer.fixed(&out);
    e = command.Encoder.init(gpa, &w, .{ .literal_minus = true });
    try testing.expectError(error.SyncLiteralRequired, e.literal(big[0..4097]));
    // without either option and without a callback
    w = std.Io.Writer.fixed(&out);
    e = command.Encoder.init(gpa, &w, .{});
    try testing.expectError(error.SyncLiteralRequired, e.literal("abc"));
    try testing.expectEqual(@as(usize, 0), w.buffered().len);
}

test "command: a synchronising literal flushes `{n}` and waits before the payload" {
    const gpa = testing.allocator;
    const Ctx = struct {
        var seen: []const u8 = "";
        var w: *std.Io.Writer = undefined;
        fn wait(_: ?*anyopaque) anyerror!void {
            seen = w.buffered();
        }
    };
    var out: [64]u8 = undefined;
    var w = std.Io.Writer.fixed(&out);
    Ctx.w = &w;
    var e = command.Encoder.init(gpa, &w, .{ .on_sync = Ctx.wait });
    try e.literal("abc");
    // at the time of the wait only the header had been written
    try testing.expectEqualStrings("{3}\r\n", Ctx.seen);
    try testing.expectEqualStrings("{3}\r\nabc", w.buffered());
}

test "command: section specifier refuses every control byte, 0x1F included, and ']'" {
    try command.checkSection("HEADER.FIELDS (DATE)");
    try testing.expectError(error.InvalidSection, command.checkSection("HEADER\x1f"));
    try testing.expectError(error.InvalidSection, command.checkSection("HEADER\x7f"));
    try testing.expectError(error.InvalidSection, command.checkSection("a]b"));
}

fn parseResp(a: std.mem.Allocator, wire_text: []const u8, opts: wire.Options) !response.Response {
    const R = struct {
        var r: std.Io.Reader = undefined;
    };
    R.r = std.Io.Reader.fixed(wire_text);
    var rd = response.Reader.init(a, &R.r, opts);
    return rd.next();
}

test "response: dispatch of LSUB, STATUS, and the codes ALERT, READ-ONLY, UNSEEN; count overflow" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const lsub = try parseResp(a, "* LSUB () \"/\" \"a\"\r\n", .{});
    try testing.expectEqualStrings("a", lsub.data.lsub.mailbox);
    const st = try parseResp(a, "* STATUS \"a\" (MESSAGES 2 RECENT 4)\r\n", .{});
    try testing.expectEqual(@as(?u32, 2), st.data.mailbox_status.attrs.messages);
    try testing.expectEqual(@as(?u32, 4), st.data.mailbox_status.attrs.recent);
    const al = try parseResp(a, "* OK [ALERT] hi\r\n", .{});
    try testing.expect(al.data.status.code == .alert);
    const ro = try parseResp(a, "* OK [READ-ONLY] hi\r\n", .{});
    try testing.expect(ro.data.status.code == .read_only);
    const un = try parseResp(a, "* OK [UNSEEN 12] hi\r\n", .{});
    try testing.expectEqual(@as(u32, 12), un.data.status.code.unseen);
    try testing.expectError(error.BadNumber, parseResp(a, "* 4294967296 EXISTS\r\n", .{}));
    // a bracket code of an unknown extension that never closes is bounded by the line budget
    const long = "* OK [FOO " ++ &@as([200]u8, @splat('a'));
    try testing.expectError(error.LineTooLong, parseResp(a, long, .{ .max_line = 64 }));
    // an untagged answer in a tagged position is refused: BYE cannot complete a command
    try testing.expectError(error.BadTaggedStatus, parseResp(a, "T1 BYE x\r\n", .{}));
    // ESEARCH MAX, LIST with a non-NIL non-string delimiter
    const es = try parseResp(a, "* ESEARCH (TAG \"A1\") MAX 5\r\n", .{});
    try testing.expectEqual(@as(?u32, 5), es.data.esearch.max);
    try testing.expectError(error.UnexpectedByte, parseResp(a, "* LIST () FOO \"a\"\r\n", .{}));
}

test "fetch: a non-NIL atom where an address list belongs is refused" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectError(error.UnexpectedByte, parseResp(a, "* 1 FETCH (ENVELOPE (NIL NIL FOO NIL NIL NIL NIL NIL NIL NIL))\r\n", .{}));
}

test "utf7: a lone high surrogate at the end of a shift run is refused" {
    // U+D83D alone: bytes D8 3D = base64 "2D0"
    try testing.expectError(error.InvalidUtf7, utf7.decodeAlloc(testing.allocator, "&2D0-"));
}

// ── client ──────────────────────────────────────────────────────────────────

const Peer = struct {
    r: std.Io.Reader,
    w: std.Io.Writer,
    buf: [4096]u8 = undefined,
    fn init(p: *Peer, script: []const u8) void {
        p.r = std.Io.Reader.fixed(script);
        p.w = std.Io.Writer.fixed(&p.buf);
    }
    fn make(p: *Peer, opts: client.Options) client.Client {
        return client.Client.init(testing.allocator, &p.r, &p.w, opts);
    }
};

const plain: client.Options = .{ .allow_plaintext_auth = true };

/// login (T1) and select (T2) already answered; `tail` is what the test is about.
fn selected(p: *Peer, comptime tail: []const u8) !client.Client {
    p.init("T1 OK\r\nT2 OK\r\n" ++ tail);
    var c = p.make(plain);
    _ = try c.login("u", "p");
    _ = try c.select("INBOX", false);
    return c;
}

test "client: greeting BYE closes, an unsolicited BYE closes, logout leaves the logout state" {
    var p: Peer = undefined;
    p.init("* BYE going away\r\n");
    var c = p.make(plain);
    defer c.deinit();
    try testing.expectError(error.ServerClosed, c.greet());
    try testing.expectEqual(client.State.logout, c.state);

    p.init("* BYE x\r\nT1 OK\r\n");
    var c2 = p.make(plain);
    defer c2.deinit();
    try testing.expectError(error.ServerClosed, c2.noop());
    try testing.expectEqual(client.State.logout, c2.state);

    p.init("T1 OK\r\n");
    var c3 = p.make(plain);
    defer c3.deinit();
    try c3.logout();
    try testing.expectEqual(client.State.logout, c3.state);
}

test "client: STARTTLS only once, only before login; tlsEstablished only after STARTTLS and only once" {
    var p: Peer = undefined;
    p.init("T1 OK\r\n");
    var c = p.make(plain);
    defer c.deinit();
    _ = try c.login("u", "p");
    try testing.expectError(error.BadState, c.startTls());

    p.init("T1 OK\r\n");
    var c2 = p.make(plain);
    defer c2.deinit();
    _ = try c2.startTls();
    try testing.expectError(error.BadState, c2.startTls());
    var r2 = std.Io.Reader.fixed("* CAPABILITY IMAP4rev1\r\nT2 OK\r\n");
    var w2buf: [256]u8 = undefined;
    var w2 = std.Io.Writer.fixed(&w2buf);
    _ = try c2.tlsEstablished(&r2, &w2);
    // negotiated flag is spent, tls is active
    try testing.expectError(error.BadState, c2.tlsEstablished(&r2, &w2));
    try testing.expectError(error.BadState, c2.startTls());
}

test "client: commands that need a session refuse before one exists" {
    var p: Peer = undefined;
    p.init("");
    var c = p.make(plain);
    defer c.deinit();
    try testing.expectError(error.BadState, c.listMailboxes(testing.allocator, "", "*"));
    try testing.expectError(error.BadState, c.lsubMailboxes(testing.allocator, "", "*"));
    try testing.expectError(error.BadState, c.statusMailbox(testing.allocator, "INBOX", &.{}));
    try testing.expectError(error.BadState, c.idleBegin());
    try testing.expectError(error.NoMailbox, c.fetchMessages(testing.allocator, "1", false, .{ .uid = true }));
    try testing.expectEqual(@as(usize, 0), p.w.buffered().len);
}

test "client: SELECT deselects the previous mailbox; the server's READ-ONLY survives a read-write request" {
    var p: Peer = undefined;
    p.init("T1 OK\r\n* 3 EXISTS\r\nT2 OK\r\nT3 OK\r\n");
    var c = p.make(plain);
    defer c.deinit();
    _ = try c.login("u", "p");
    _ = try c.select("A", false);
    try testing.expectEqual(@as(u32, 3), c.mailbox.exists);
    _ = try c.select("B", false);
    try testing.expectEqual(@as(u32, 0), c.mailbox.exists);

    p.init("T1 OK\r\n* OK [READ-ONLY] x\r\nT2 OK\r\n");
    var c2 = p.make(plain);
    defer c2.deinit();
    _ = try c2.login("u", "p");
    _ = try c2.select("A", false);
    try testing.expect(c2.mailbox.read_only);
}

test "client: a tagged answer with another tag is UnknownTag, a tagged NO is CommandFailed (fetch, search, list, lsub, status)" {
    // `out_gpa` owns what a failed call already copied out: an arena, as the intended use.
    var out_arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer out_arena.deinit();
    const gpa = out_arena.allocator();
    var p: Peer = undefined;
    {
        var c = try selected(&p, "T9 OK\r\n");
        defer c.deinit();
        try testing.expectError(error.UnknownTag, c.fetchMessages(gpa, "1", false, .{ .uid = true }));
    }
    {
        var c = try selected(&p, "T3 NO no\r\n");
        defer c.deinit();
        try testing.expectError(error.CommandFailed, c.fetchMessages(gpa, "1", false, .{ .uid = true }));
    }
    const crit: search.Criteria = .{};
    {
        var c = try selected(&p, "T9 OK\r\n");
        defer c.deinit();
        try testing.expectError(error.UnknownTag, c.searchMessages(gpa, false, .{}, &crit));
    }
    {
        var c = try selected(&p, "T3 NO no\r\n");
        defer c.deinit();
        try testing.expectError(error.CommandFailed, c.searchMessages(gpa, false, .{}, &crit));
    }
    {
        var c = try selected(&p, "T9 OK\r\n");
        defer c.deinit();
        try testing.expectError(error.UnknownTag, c.listMailboxes(gpa, "", "*"));
    }
    {
        var c = try selected(&p, "T3 NO no\r\n");
        defer c.deinit();
        try testing.expectError(error.CommandFailed, c.listMailboxes(gpa, "", "*"));
    }
    {
        var c = try selected(&p, "T9 OK\r\n");
        defer c.deinit();
        try testing.expectError(error.UnknownTag, c.lsubMailboxes(gpa, "", "*"));
    }
    {
        var c = try selected(&p, "T3 NO no\r\n");
        defer c.deinit();
        try testing.expectError(error.CommandFailed, c.lsubMailboxes(gpa, "", "*"));
    }
    {
        var c = try selected(&p, "T9 OK\r\n");
        defer c.deinit();
        try testing.expectError(error.UnknownTag, c.statusMailbox(gpa, "INBOX", &.{.messages}));
    }
    {
        var c = try selected(&p, "T3 NO no\r\n");
        defer c.deinit();
        try testing.expectError(error.CommandFailed, c.statusMailbox(gpa, "INBOX", &.{.messages}));
    }
}

test "client: two SEARCH answers to one command are a mismatch" {
    var p: Peer = undefined;
    var c = try selected(&p, "* SEARCH 1\r\n* SEARCH 2\r\nT3 OK\r\n");
    defer c.deinit();
    const crit: search.Criteria = .{};
    var out_arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer out_arena.deinit();
    try testing.expectError(error.SearchResponseMismatch, c.searchMessages(out_arena.allocator(), false, .{}, &crit));
}

test "client: capabilities switch the encoder's literal and UTF-8 options one by one" {
    var p: Peer = undefined;
    p.init("* CAPABILITY IMAP4rev1 LITERAL-\r\nT1 OK\r\n");
    var c = p.make(plain);
    defer c.deinit();
    _ = try c.capability();
    try testing.expect(c.enc.opts.literal_minus);
    try testing.expect(!c.enc.opts.literal_plus);
    try testing.expect(!c.enc.opts.quoted_utf8);

    p.init("* CAPABILITY IMAP4rev1 UTF8=ACCEPT\r\nT1 OK\r\n");
    var c2 = p.make(plain);
    defer c2.deinit();
    _ = try c2.capability();
    try testing.expect(c2.enc.opts.quoted_utf8);
    try testing.expect(!c2.enc.opts.literal_minus);
}

test "client: memory held for one response line is released before the next (a long run of untagged lines)" {
    var fba_buf: [16 * 1024]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&fba_buf);
    var script: std.ArrayList(u8) = .empty;
    defer script.deinit(testing.allocator);
    for (0..2000) |_| try script.appendSlice(testing.allocator, "* 1 EXISTS\r\n");
    try script.appendSlice(testing.allocator, "T1 OK\r\n");
    var r = std.Io.Reader.fixed(script.items);
    var wb: [64]u8 = undefined;
    var w = std.Io.Writer.fixed(&wb);
    var c = client.Client.init(fba.allocator(), &r, &w, .{});
    defer c.deinit();
    _ = try c.noop();
}

test "search: every part of the criteria tree is checked before anything is written" {
    const gpa = testing.allocator;
    var out: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&out);
    var e = command.Encoder.init(gpa, &w, .{});
    const ok: search.Criteria = .{};
    const bad_seq: search.Criteria = .{ .seq_set = "1 2" };
    const bad_flag: search.Criteria = .{ .not_flag = &.{"bad flag"} };
    try testing.expectError(error.InvalidFlag, search.encode(&e, "T1", false, .{}, &bad_flag));
    const first_bad = [_][2]*const search.Criteria{.{ &bad_seq, &ok }};
    try testing.expectError(error.InvalidSequenceSet, search.encode(&e, "T1", false, .{}, &.{ .either = &first_bad }));
    const second_bad = [_][2]*const search.Criteria{.{ &ok, &bad_seq }};
    try testing.expectError(error.InvalidSequenceSet, search.encode(&e, "T1", false, .{}, &.{ .either = &second_bad }));
    try testing.expectEqual(@as(usize, 0), w.buffered().len);
}

test "client: SEARCH needs a selected mailbox" {
    var p: Peer = undefined;
    p.init("");
    var c = p.make(plain);
    defer c.deinit();
    const crit: search.Criteria = .{};
    try testing.expectError(error.NoMailbox, c.searchMessages(testing.allocator, false, .{}, &crit));
    try testing.expectEqual(@as(usize, 0), p.w.buffered().len);
}
