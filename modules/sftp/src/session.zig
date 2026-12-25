// SPDX-License-Identifier: MIT

//! The client's side of an SFTP connection without I/O: requests go into a
//! `std.Io.Writer`, what the server sent is fed in as octets, in pieces of any
//! size, and comes back as events.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const wire = @import("wire.zig");
const Request = wire.Request;
const Response = wire.Response;

/// Names one request on the wire. Slot in the low bits, generation above, so
/// an answer that comes twice, or for a request never made, finds nobody.
pub const RequestId = u32;

pub const Session = struct {
    gpa: Allocator,
    state: State = .idle,
    max_packet: u32,
    /// The longest packet the server takes, its length field included. 34000
    /// until `applyLimits`.
    peer_max_packet: u32 = wire.min_peer_packet,
    /// What `limits@openssh.com` said; zeros before.
    limits: wire.Limits = .{},

    slots: []Slot,
    /// How many low bits of an id are the slot.
    slot_bits: u5,
    free: ?u16,
    in_flight: u16 = 0,

    /// The extensions of the server's VERSION, as it sent them.
    extensions: wire.Pairs = .{},
    extension_bytes: []u8 = &.{},
    known: std.EnumSet(wire.Extension) = .empty,

    head: [4]u8 = undefined,
    head_len: u8 = 0,
    /// A packet that came in pieces is put together here.
    packet: []u8 = &.{},
    packet_len: u32 = 0,

    const State = enum { idle, greeting, ready, broken };

    const Slot = struct {
        id: RequestId,
        used: bool = false,
        abandoned: bool = false,
        kind: Request.Kind = .limits,
        /// Of a READ: how many octets were asked for.
        asked: u32 = 0,
        context: u64 = 0,
        next_free: ?u16 = null,
    };

    pub const Options = struct {
        /// The longest packet taken from the server, its length field not
        /// counted. OpenSSH's own bound is 256 KiB. At least 34000.
        max_packet: u32 = 256 * 1024,
        /// Requests without an answer at one time, 1 to `max_requests`.
        max_outstanding: u16 = 64,
    };

    pub const max_requests = 4096;

    pub const InitError = Allocator.Error || error{
        /// `max_packet` under 34000, or `max_outstanding` 0 or over `max_requests`.
        InvalidOptions,
    };

    pub fn init(gpa: Allocator, options: Options) InitError!Session {
        if (options.max_packet < wire.min_peer_packet) return error.InvalidOptions;
        if (options.max_outstanding == 0 or options.max_outstanding > max_requests) return error.InvalidOptions;
        const slots = try gpa.alloc(Slot, options.max_outstanding);
        for (slots, 0..) |*slot, i| slot.* = .{
            .id = @intCast(i),
            .next_free = if (i + 1 < slots.len) @intCast(i + 1) else null,
        };
        return .{
            .gpa = gpa,
            .max_packet = options.max_packet,
            .slots = slots,
            .slot_bits = @intCast(std.math.log2_int_ceil(u16, options.max_outstanding)),
            .free = 0,
        };
    }

    pub fn deinit(s: *Session) void {
        s.gpa.free(s.slots);
        s.gpa.free(s.packet);
        s.gpa.free(s.extension_bytes);
        s.* = undefined;
    }

    // ── to the server ───────────────────────────────────────────────────────

    pub const StartError = Writer.Error || error{
        /// The session has been started before.
        AlreadyStarted,
    };

    /// Sends SSH_FXP_INIT. The answer comes out of `feed` as `.ready`.
    pub fn start(s: *Session, w: *Writer) StartError!void {
        if (s.state != .idle) return error.AlreadyStarted;
        s.state = .greeting;
        errdefer s.state = .broken;
        wire.writeInit(w, wire.min_peer_packet, .{}) catch return error.WriteFailed;
    }

    pub const RequestError = Writer.Error || Request.CheckError || error{
        /// No `.ready` yet.
        NotReady,
        /// An error ended this session before, or a write failed in the
        /// middle of a packet.
        SessionBroken,
        /// `available()` is 0.
        TooManyRequests,
        /// The server did not announce the extension in the version we know.
        UnsupportedExtension,
        /// The request is longer than the server takes: a path of over 33 KB,
        /// or more data than `writeChunk()`.
        PacketTooLarge,
    };

    /// Writes one request. `context` comes back with its answer and is for the
    /// caller alone. `error.WriteFailed` ends the session, for half a packet
    /// may be out; after any other error nothing was written.
    pub fn request(s: *Session, w: *Writer, r: Request, context: u64) RequestError!RequestId {
        switch (s.state) {
            .ready => {},
            .broken => return error.SessionBroken,
            .idle, .greeting => return error.NotReady,
        }
        if (r.extension()) |e| if (!s.known.contains(e)) return error.UnsupportedExtension;
        try r.check();
        const index = s.free orelse return error.TooManyRequests;
        const slot = &s.slots[index];
        wire.writeRequest(w, s.peer_max_packet, slot.id, r) catch |err| switch (err) {
            error.WriteFailed => {
                s.state = .broken;
                return error.WriteFailed;
            },
            error.PacketTooLarge => return error.PacketTooLarge,
        };
        s.free = slot.next_free;
        slot.used = true;
        slot.abandoned = false;
        slot.kind = r;
        slot.asked = if (r == .read) r.read.len else 0;
        slot.context = context;
        s.in_flight += 1;
        return slot.id;
    }

    /// How many more requests fit now.
    pub fn available(s: *const Session) usize {
        return s.slots.len - s.in_flight;
    }

    /// How many answers are still to come, those of abandoned requests too.
    pub fn outstanding(s: *const Session) usize {
        return s.in_flight;
    }

    /// The caller no longer wants this answer: it will come out as `.dropped`.
    /// The request keeps its place until then, for its id is in use. An id
    /// that is not outstanding is ignored.
    pub fn abandon(s: *Session, id: RequestId) void {
        const slot = s.find(id) orelse return;
        slot.abandoned = true;
    }

    fn find(s: *Session, id: RequestId) ?*Slot {
        const index = id & ((@as(u32, 1) << s.slot_bits) - 1);
        if (index >= s.slots.len) return null;
        const slot = &s.slots[index];
        return if (slot.used and slot.id == id) slot else null;
    }

    fn release(s: *Session, slot: *Slot) void {
        const index = slot.id & ((@as(u32, 1) << s.slot_bits) - 1);
        slot.used = false;
        slot.id +%= @as(u32, 1) << s.slot_bits;
        slot.next_free = s.free;
        s.free = @intCast(index);
        s.in_flight -= 1;
    }

    /// Ends the session: every later call gives `error.SessionBroken`. For a
    /// caller whose transport failed.
    pub fn fail(s: *Session) void {
        s.state = .broken;
    }

    // ── what the server can do ──────────────────────────────────────────────

    /// Whether the server announced `e` in the version we know.
    pub fn supports(s: *const Session, e: wire.Extension) bool {
        return s.known.contains(e);
    }

    /// Takes the answer to a `.limits` request.
    pub fn applyLimits(s: *Session, limits: wire.Limits) void {
        s.limits = limits;
        s.peer_max_packet = if (limits.max_packet == 0)
            @max(wire.min_peer_packet, s.max_packet)
        else
            @intCast(@min(limits.max_packet, s.max_packet));
    }

    /// The most file data worth asking for in one READ: the server's limit,
    /// 32 KiB when it has not told one, and what our own `max_packet` holds.
    pub fn readChunk(s: *const Session) u32 {
        const told = if (s.limits.max_read == 0) wire.default_chunk else s.limits.max_read;
        return @intCast(@min(told, s.max_packet - packet_overhead));
    }

    /// The most file data one WRITE may carry. At least 1.
    pub fn writeChunk(s: *const Session) u32 {
        const told = if (s.limits.max_write == 0) wire.default_chunk else s.limits.max_write;
        return @intCast(@max(1, @min(told, s.peer_max_packet -| packet_overhead)));
    }

    /// Around the data of a WRITE: lengths, type, id, offset and the longest handle.
    const packet_overhead = 4 + 1 + 4 + (4 + wire.max_handle) + 8 + 4;

    // ── from the server ─────────────────────────────────────────────────────

    pub const Event = union(enum) {
        /// The server's VERSION came: requests may be made.
        ready,
        answer: Answer,
        /// The answer to an abandoned request came: a place is free again.
        dropped: RequestId,
        /// An abandoned OPEN or OPENDIR succeeded. Somebody has to close it.
        orphan: wire.Handle,
    };

    pub const Answer = struct {
        id: RequestId,
        context: u64,
        kind: Request.Kind,
        /// Of the kind the request can have, or a `.status`. A request that
        /// brings something back never gets a `.status` with `.ok`.
        /// Borrows from the octets given to `feed`, or from the session.
        response: Response,
    };

    pub const ProtocolError = wire.ParseError || error{
        /// The first octets are no VERSION packet. Mostly a text: a shell
        /// start-up file that prints, or an error message of the login.
        NotSftp,
        /// The server's version is not 3.
        UnsupportedVersion,
        /// A packet over `max_packet`.
        PacketTooLong,
        /// An answer nobody waits for: an unknown id, or a second answer.
        UnknownRequest,
        /// The answer is not of a kind its request can have, or holds more
        /// data than was asked for, or none.
        UnexpectedAnswer,
        SessionBroken,
    };

    pub const FeedError = ProtocolError || Allocator.Error;

    /// Takes octets off the front of `bytes` until an event is complete;
    /// `null` when all are taken and more are needed. What the event borrows
    /// is valid until the next call, and as long as `bytes` were.
    ///
    /// `error.OutOfMemory` takes nothing that is not kept: the call may be
    /// repeated. Every other error ends the session.
    pub fn feed(s: *Session, bytes: *[]const u8) FeedError!?Event {
        if (s.state == .broken) return error.SessionBroken;
        return s.feedInner(bytes) catch |err| {
            if (err != error.OutOfMemory) s.state = .broken;
            return err;
        };
    }

    fn feedInner(s: *Session, bytes: *[]const u8) FeedError!?Event {
        const before = bytes.*;
        const body = try s.frame(bytes) orelse return null;
        return switch (s.state) {
            .ready => try s.answered(body),
            .greeting => s.greeted(body) catch |err| {
                // Out of memory, the whole packet is there for the next call.
                if (body.ptr == s.packet.ptr) {
                    s.head_len = 4;
                    s.packet_len = @intCast(body.len);
                } else bytes.* = before;
                return err;
            },
            .idle, .broken => error.UnexpectedPacket,
        };
    }

    /// The next packet without its length field, or null.
    fn frame(s: *Session, bytes: *[]const u8) FeedError!?[]const u8 {
        if (s.head_len == 0 and bytes.len >= 4) {
            const len = std.mem.readInt(u32, bytes.*[0..4], .big);
            try s.checkLen(len);
            if (bytes.len - 4 >= len) {
                const body = bytes.*[4..][0..len];
                bytes.* = bytes.*[4 + len ..];
                return body;
            }
        }
        if (s.head_len < 4) {
            const n = @min(4 - s.head_len, bytes.len);
            @memcpy(s.head[s.head_len..][0..n], bytes.*[0..n]);
            s.head_len += @intCast(n);
            bytes.* = bytes.*[n..];
            if (s.head_len < 4) return null;
        }
        const len = std.mem.readInt(u32, &s.head, .big);
        try s.checkLen(len);
        if (s.packet.len < len) {
            // Nothing of this packet is in the old one.
            const bigger = try s.gpa.alloc(u8, @min(s.max_packet, @max(len, 4096)));
            s.gpa.free(s.packet);
            s.packet = bigger;
        }
        const n = @min(len - s.packet_len, bytes.len);
        @memcpy(s.packet[s.packet_len..][0..n], bytes.*[0..n]);
        s.packet_len += @intCast(n);
        bytes.* = bytes.*[n..];
        if (s.packet_len < len) return null;
        s.head_len = 0;
        s.packet_len = 0;
        return s.packet[0..len];
    }

    fn checkLen(s: *Session, len: u32) ProtocolError!void {
        if (len > s.max_packet) return if (s.state == .greeting) error.NotSftp else error.PacketTooLong;
        if (len == 0) return error.MalformedPacket;
    }

    fn greeted(s: *Session, body: []const u8) FeedError!Event {
        const hello = wire.parseVersion(body) catch |err| switch (err) {
            error.UnexpectedPacket => return error.NotSftp,
            error.MalformedPacket => return error.MalformedPacket,
        };
        if (hello.version != wire.protocol_version) return error.UnsupportedVersion;
        s.extension_bytes = try s.gpa.dupe(u8, hello.extensions.bytes);
        s.extensions = .{ .count = hello.extensions.count, .bytes = s.extension_bytes };
        var it = s.extensions.iterator();
        while (it.next()) |pair| {
            if (wire.Extension.fromPair(pair)) |e| s.known.insert(e);
        }
        s.state = .ready;
        return .ready;
    }

    fn answered(s: *Session, body: []const u8) FeedError!Event {
        const got = try wire.parseResponse(body);
        const slot = s.find(got.id) orelse return error.UnknownRequest;
        const wanted = Request.answer(slot.kind);
        switch (got.response) {
            .status => |status| if (status.code == .ok) {
                // Success without what was asked for. An extension we do not
                // know may well answer so.
                if (wanted != .status and slot.kind != .extended) return error.UnexpectedAnswer;
            },
            // A server that has nothing says EOF. Taken as a short read, no
            // data at all would be asked for again and again.
            .data => |data| if (wanted != .data or data.len > slot.asked or (data.len == 0 and slot.asked != 0))
                return error.UnexpectedAnswer,
            else => if (got.response != wanted) return error.UnexpectedAnswer,
        }
        const answer: Answer = .{ .id = got.id, .context = slot.context, .kind = slot.kind, .response = got.response };
        const abandoned = slot.abandoned;
        s.release(slot);
        if (!abandoned) return .{ .answer = answer };
        if (got.response == .handle)
            return .{ .orphan = wire.Handle.from(got.response.handle) catch return error.MalformedPacket };
        return .{ .dropped = got.id };
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// A session past its greeting, and the server's side in a few words.
const Bench = struct {
    s: Session,
    out: Writer.Allocating,
    /// The last answer: the event borrows from it.
    buf: [1024]u8 = undefined,

    fn init(options: Session.Options, extensions: []const wire.Pairs.Pair) !Bench {
        var b: Bench = .{ .s = try .init(testing.allocator, options), .out = .init(testing.allocator) };
        errdefer b.deinit();
        try b.s.start(&b.out.writer);
        try testing.expectEqualSlices(u8, "\x00\x00\x00\x05\x01\x00\x00\x00\x03", b.out.written());
        b.out.clearRetainingCapacity();
        var pair_buf: [512]u8 = undefined;
        var buf: [600]u8 = undefined;
        var w: Writer = .fixed(&buf);
        try wire.writeVersion(&w, buf.len, .{ .extensions = try wire.Pairs.encode(&pair_buf, extensions) });
        var bytes: []const u8 = w.buffered();
        try testing.expectEqual(Session.Event.ready, (try b.s.feed(&bytes)).?);
        return b;
    }

    fn deinit(b: *Bench) void {
        b.s.deinit();
        b.out.deinit();
    }

    fn answer(b: *Bench, id: RequestId, response: Response) !?Session.Event {
        var w: Writer = .fixed(&b.buf);
        try wire.writeResponse(&w, b.buf.len, id, response);
        var bytes: []const u8 = w.buffered();
        const event = try b.s.feed(&bytes);
        try testing.expectEqual(@as(usize, 0), bytes.len);
        return event;
    }
};

test "answers in any order find their requests" {
    var b: Bench = try .init(.{ .max_outstanding = 3 }, &.{});
    defer b.deinit();
    const w = &b.out.writer;
    const a = try b.s.request(w, .{ .stat = "a" }, 10);
    const c = try b.s.request(w, .{ .open = .{ .path = "c", .flags = .{ .read = true } } }, 11);
    const d = try b.s.request(w, .{ .close = "h" }, 12);
    try testing.expectError(error.TooManyRequests, b.s.request(w, .{ .stat = "e" }, 13));
    try testing.expectEqual(@as(usize, 0), b.s.available());

    const last = (try b.answer(d, .{ .status = .{ .code = .ok } })).?.answer;
    try testing.expectEqual(@as(u64, 12), last.context);
    try testing.expectEqual(Request.Kind.close, last.kind);
    const first = (try b.answer(a, .{ .attributes = .{ .size = 5 } })).?.answer;
    try testing.expectEqual(@as(u64, 10), first.context);
    try testing.expectEqual(@as(?u64, 5), first.response.attributes.size);
    const middle = (try b.answer(c, .{ .handle = "xyz" })).?.answer;
    try testing.expectEqualStrings("xyz", middle.response.handle);
    try testing.expectEqual(@as(usize, 3), b.s.available());
}

test "a second answer, an unknown id and an id of an empty place end the session" {
    for ([_]enum { twice, unknown, beyond, before_any }{ .twice, .unknown, .beyond, .before_any }) |case| {
        var b: Bench = try .init(.{ .max_outstanding = 3 }, &.{});
        defer b.deinit();
        const ok: Response = .{ .status = .{ .code = .ok } };
        const id: RequestId = switch (case) {
            .twice => id: {
                const id = try b.s.request(&b.out.writer, .{ .close = "h" }, 0);
                _ = try b.answer(id, ok);
                // The place is taken again, under another id.
                const next = try b.s.request(&b.out.writer, .{ .close = "h" }, 0);
                try testing.expect(next != id);
                break :id id;
            },
            .unknown => 1000,
            .beyond => 3,
            .before_any => 0,
        };
        try testing.expectError(error.UnknownRequest, b.answer(id, ok));
        try testing.expectError(error.SessionBroken, b.answer(id, ok));
        try testing.expectError(error.SessionBroken, b.s.request(&b.out.writer, .{ .close = "h" }, 0));
    }
}

test "ids do not repeat until the generations wrap" {
    var b: Bench = try .init(.{ .max_outstanding = 1 }, &.{});
    defer b.deinit();
    for (0..5) |i| {
        const id = try b.s.request(&b.out.writer, .{ .close = "h" }, 0);
        try testing.expectEqual(@as(u32, @intCast(i)), id);
        _ = try b.answer(id, .{ .status = .{ .code = .ok } });
    }
    b.s.slots[0].id = std.math.maxInt(u32);
    const id = try b.s.request(&b.out.writer, .{ .close = "h" }, 0);
    _ = try b.answer(id, .{ .status = .{ .code = .ok } });
    try testing.expectEqual(@as(u32, 0), try b.s.request(&b.out.writer, .{ .close = "h" }, 0));
}

test "each request takes the answers it can have and no other" {
    const answers = [_]Response{
        .{ .handle = "h" },
        .{ .data = "d" },
        .{ .names = .{ .count = 0, .bytes = "" } },
        .{ .attributes = .{} },
        .{ .extended = "" },
        .{ .status = .{ .code = .ok } },
        .{ .status = .{ .code = .failure } },
    };
    const extensions = comptime ext: {
        var pairs: [std.enums.values(wire.Extension).len]wire.Pairs.Pair = undefined;
        for (std.enums.values(wire.Extension), &pairs) |e, *p| p.* = .{ .name = e.wireName(), .data = e.wireVersion() };
        const final = pairs;
        break :ext final;
    };
    const two: Request.TwoPaths = .{ .old = "a", .new = "b" };
    const requests = [_]struct { Request, usize }{
        .{ .{ .open = .{ .path = "a", .flags = .{} } }, 0 },
        .{ .{ .opendir = "a" }, 0 },
        .{ .{ .read = .{ .handle = "h", .offset = 0, .len = 1 } }, 1 },
        .{ .{ .readdir = "h" }, 2 },
        .{ .{ .realpath = "." }, 2 },
        .{ .{ .readlink = "l" }, 2 },
        .{ .{ .expand_path = "~" }, 2 },
        .{ .{ .home_directory = "" }, 2 },
        .{ .{ .stat = "a" }, 3 },
        .{ .{ .lstat = "a" }, 3 },
        .{ .{ .fstat = "h" }, 3 },
        .{ .{ .statvfs = "a" }, 4 },
        .{ .{ .fstatvfs = "h" }, 4 },
        .{ .limits, 4 },
        .{ .{ .close = "h" }, 5 },
        .{ .{ .write = .{ .handle = "h", .offset = 0, .data = "x" } }, 5 },
        .{ .{ .setstat = .{ .path = "a", .attributes = .{} } }, 5 },
        .{ .{ .fsetstat = .{ .handle = "a", .attributes = .{} } }, 5 },
        .{ .{ .lsetstat = .{ .path = "a", .attributes = .{} } }, 5 },
        .{ .{ .remove = "a" }, 5 },
        .{ .{ .mkdir = .{ .path = "a", .attributes = .{} } }, 5 },
        .{ .{ .rmdir = "a" }, 5 },
        .{ .{ .rename = two }, 5 },
        .{ .{ .posix_rename = two }, 5 },
        .{ .{ .hardlink = two }, 5 },
        .{ .{ .symlink = .{ .target = "a", .link = "b" } }, 5 },
        .{ .{ .fsync = "h" }, 5 },
        .{ .{ .copy_data = .{ .from = "h", .from_offset = 0, .len = 0, .to = "i", .to_offset = 0 } }, 5 },
        .{ .{ .extended = .{ .name = "x", .payload = "" } }, 4 },
    };
    for (requests) |case| {
        for (answers, 0..) |response, i| {
            var b: Bench = try .init(.{}, &extensions);
            defer b.deinit();
            const id = try b.s.request(&b.out.writer, case[0], 0);
            const fits = i == case[1] or i == 6 or (i == 5 and case[0] == .extended);
            if (fits) {
                try testing.expectEqualDeep(response, (try b.answer(id, response)).?.answer.response);
            } else {
                try testing.expectError(error.UnexpectedAnswer, b.answer(id, response));
            }
        }
    }
}

test "DATA longer than asked for, and DATA of nothing, end the session" {
    for ([_][]const u8{ "12345", "" }) |data| {
        var b: Bench = try .init(.{}, &.{});
        defer b.deinit();
        const id = try b.s.request(&b.out.writer, .{ .read = .{ .handle = "h", .offset = 0, .len = 4 } }, 0);
        try testing.expectError(error.UnexpectedAnswer, b.answer(id, .{ .data = data }));
    }
    var b: Bench = try .init(.{}, &.{});
    defer b.deinit();
    var id = try b.s.request(&b.out.writer, .{ .read = .{ .handle = "h", .offset = 0, .len = 4 } }, 0);
    try testing.expectEqualStrings("1234", (try b.answer(id, .{ .data = "1234" })).?.answer.response.data);
    // Nothing asked for, nothing sent: that one is right.
    id = try b.s.request(&b.out.writer, .{ .read = .{ .handle = "h", .offset = 0, .len = 0 } }, 0);
    try testing.expectEqualStrings("", (try b.answer(id, .{ .data = "" })).?.answer.response.data);
}

test "an abandoned request keeps its place until its answer comes" {
    var b: Bench = try .init(.{ .max_outstanding = 2 }, &.{});
    defer b.deinit();
    const w = &b.out.writer;
    const a = try b.s.request(w, .{ .stat = "a" }, 0);
    const o = try b.s.request(w, .{ .open = .{ .path = "c", .flags = .{} } }, 0);
    b.s.abandon(a);
    b.s.abandon(o);
    b.s.abandon(12345);
    try testing.expectError(error.TooManyRequests, b.s.request(w, .{ .stat = "e" }, 0));
    try testing.expectEqual(a, (try b.answer(a, .{ .attributes = .{} })).?.dropped);
    try testing.expectEqual(@as(usize, 1), b.s.available());
    // The file is open on the server, whatever we wanted.
    const orphan = (try b.answer(o, .{ .handle = "left" })).?.orphan;
    try testing.expectEqualStrings("left", orphan.slice());
    const again = try b.s.request(w, .{ .opendir = "d" }, 0);
    b.s.abandon(again);
    try testing.expectEqual(again, (try b.answer(again, .{ .status = .{ .code = .no_such_file } })).?.dropped);
    // The next user of the place is not abandoned.
    const next = try b.s.request(w, .{ .stat = "f" }, 7);
    try testing.expectEqual(@as(u64, 7), (try b.answer(next, .{ .attributes = .{} })).?.answer.context);
}

test "octet by octet and all at once give the same events" {
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try wire.writeResponse(&w, buf.len, 0, .{ .data = "hello" });
    try wire.writeResponse(&w, buf.len, 1, .{ .status = .{ .code = .eof, .message = "end" } });
    for ([_]usize{ 1, 2, 3, 5, 7, 200 }) |piece| {
        var b: Bench = try .init(.{}, &.{});
        defer b.deinit();
        for (0..2) |i| _ = try b.s.request(&b.out.writer, .{ .read = .{ .handle = "h", .offset = i, .len = 9 } }, i);
        var rest: []const u8 = w.buffered();
        var seen: usize = 0;
        while (rest.len != 0) {
            const n = @min(piece, rest.len);
            var bytes = rest[0..n];
            rest = rest[n..];
            while (try b.s.feed(&bytes)) |event| : (seen += 1) switch (seen) {
                0 => try testing.expectEqualStrings("hello", event.answer.response.data),
                1 => try testing.expectEqualStrings("end", event.answer.response.status.message),
                else => return error.TestUnexpectedResult,
            };
            try testing.expectEqual(@as(usize, 0), bytes.len);
        }
        try testing.expectEqual(@as(usize, 2), seen);
    }
}

test "a length over the bound is refused before anything is allocated for it" {
    var b: Bench = try .init(.{ .max_packet = 34000 }, &.{});
    defer b.deinit();
    _ = try b.s.request(&b.out.writer, .{ .stat = "a" }, 0);
    var bytes: []const u8 = "\x00\x00\x84\xd1";
    try testing.expectError(error.PacketTooLong, b.s.feed(&bytes));
    try testing.expectEqual(@as(usize, 0), b.s.packet.len);

    var c: Bench = try .init(.{ .max_packet = 34000 }, &.{});
    defer c.deinit();
    bytes = "\x00\x00\x84\xd0";
    try testing.expectEqual(null, try c.s.feed(&bytes));
    bytes = "\x00\x00\x00\x00";
    var d: Bench = try .init(.{}, &.{});
    defer d.deinit();
    try testing.expectError(error.MalformedPacket, d.s.feed(&bytes));
}

test "a server that talks something else" {
    const cases = [_]struct { []const u8, anyerror }{
        // "Welcome to ..." read as a length: what a printing .bashrc does.
        .{ "Welcome to host\n", error.NotSftp },
        .{ "\x00\x00\x00\x05\x65\x00\x00\x00\x03", error.NotSftp },
        .{ "\x00\x00\x00\x05\x02\x00\x00\x00\x02", error.UnsupportedVersion },
        .{ "\x00\x00\x00\x05\x02\x00\x00\x00\x04", error.UnsupportedVersion },
        .{ "\x00\x00\x00\x03\x02\x00\x00", error.MalformedPacket },
    };
    for (cases) |case| {
        var s: Session = try .init(testing.allocator, .{});
        defer s.deinit();
        var sink: [16]u8 = undefined;
        var w: Writer = .fixed(&sink);
        try testing.expectError(error.NotReady, s.request(&w, .{ .stat = "a" }, 0));
        try s.start(&w);
        try testing.expectError(error.AlreadyStarted, s.start(&w));
        try testing.expectError(error.NotReady, s.request(&w, .{ .stat = "a" }, 0));
        var bytes = case[0];
        try testing.expectError(case[1], s.feed(&bytes));
        try testing.expectError(error.SessionBroken, s.feed(&bytes));
    }
}

test "an extension is used only when announced in its version" {
    var b: Bench = try .init(.{}, &.{
        .{ .name = "statvfs@openssh.com", .data = "2" },
        .{ .name = "fsync@openssh.com", .data = "9" },
        .{ .name = "something-else", .data = "x" },
    });
    defer b.deinit();
    try testing.expect(b.s.supports(.statvfs));
    try testing.expect(!b.s.supports(.fsync));
    try testing.expectError(error.UnsupportedExtension, b.s.request(&b.out.writer, .{ .fsync = "h" }, 0));
    try testing.expectEqual(@as(usize, 0), b.out.written().len);
    _ = try b.s.request(&b.out.writer, .{ .statvfs = "/" }, 0);
    try testing.expectEqual(@as(u32, 3), b.s.extensions.count);
    var it = b.s.extensions.iterator();
    _ = it.next();
    _ = it.next();
    try testing.expectEqualStrings("something-else", it.next().?.name);
}

test "chunks follow the limits of both sides" {
    var b: Bench = try .init(.{}, &.{});
    defer b.deinit();
    try testing.expectEqual(@as(u32, 32768), b.s.readChunk());
    try testing.expectEqual(@as(u32, 32768), b.s.writeChunk());
    // OpenSSH 10.
    b.s.applyLimits(.{ .max_packet = 262144, .max_read = 261120, .max_write = 261120, .max_open_handles = 1019 });
    try testing.expectEqual(@as(u32, 261120), b.s.readChunk());
    try testing.expectEqual(@as(u32, 261120), b.s.writeChunk());
    try testing.expectEqual(@as(u32, 262144), b.s.peer_max_packet);
    // Hostile or odd ones.
    b.s.applyLimits(.{ .max_packet = std.math.maxInt(u64), .max_read = std.math.maxInt(u64), .max_write = std.math.maxInt(u64) });
    try testing.expectEqual(@as(u32, 262144 - 281), b.s.readChunk());
    try testing.expectEqual(@as(u32, 262144 - 281), b.s.writeChunk());
    b.s.applyLimits(.{ .max_packet = 1, .max_read = 1, .max_write = 1 });
    try testing.expectEqual(@as(u32, 1), b.s.readChunk());
    try testing.expectEqual(@as(u32, 1), b.s.writeChunk());
    try testing.expectError(error.PacketTooLarge, b.s.request(&b.out.writer, .{ .stat = "a" }, 0));
    b.s.applyLimits(.{});
    try testing.expectEqual(@as(u32, 262144), b.s.peer_max_packet);
    try testing.expectEqual(@as(u32, 32768), b.s.writeChunk());
}

test "the largest WRITE fits what every server takes, with the longest handle" {
    var b: Bench = try .init(.{}, &.{});
    defer b.deinit();
    const data: [32768]u8 = @splat('d');
    const handle: [256]u8 = @splat('h');
    _ = try b.s.request(&b.out.writer, .{ .write = .{ .handle = &handle, .offset = 0, .data = &data } }, 0);
    try testing.expectEqual(@as(usize, 32768 + 281), b.out.written().len);
}

test "a failed write ends the session, a refused request does not" {
    var b: Bench = try .init(.{ .max_outstanding = 1 }, &.{});
    defer b.deinit();
    var small: [8]u8 = undefined;
    var w: Writer = .fixed(&small);
    try testing.expectError(error.InvalidPath, b.s.request(&w, .{ .stat = "\x00" }, 0));
    try testing.expectEqual(@as(usize, 1), b.s.available());
    try testing.expectError(error.WriteFailed, b.s.request(&w, .{ .stat = "abcdef" }, 0));
    try testing.expectError(error.SessionBroken, b.s.request(&b.out.writer, .{ .stat = "a" }, 0));
}

test "options out of range" {
    try testing.expectError(error.InvalidOptions, Session.init(testing.allocator, .{ .max_packet = 33999 }));
    try testing.expectError(error.InvalidOptions, Session.init(testing.allocator, .{ .max_outstanding = 0 }));
    try testing.expectError(error.InvalidOptions, Session.init(testing.allocator, .{ .max_outstanding = 4097 }));
    var s: Session = try .init(testing.allocator, .{ .max_outstanding = 4096 });
    s.deinit();
}

test "feed may be repeated after OutOfMemory" {
    var failing: testing.FailingAllocator = .init(testing.allocator, .{});
    var s: Session = try .init(failing.allocator(), .{});
    defer s.deinit();
    var sink: [64]u8 = undefined;
    var w: Writer = .fixed(&sink);
    try s.start(&w);
    var pair_buf: [64]u8 = undefined;
    var buf: [64]u8 = undefined;
    var v: Writer = .fixed(&buf);
    try wire.writeVersion(&v, buf.len, .{ .extensions = try wire.Pairs.encode(&pair_buf, &.{.{ .name = "limits@openssh.com", .data = "1" }}) });
    var bytes: []const u8 = v.buffered()[0..9];
    failing.fail_index = failing.alloc_index;
    try testing.expectError(error.OutOfMemory, s.feed(&bytes));
    failing.fail_index = std.math.maxInt(usize);
    try testing.expectEqual(null, try s.feed(&bytes));
    bytes = v.buffered()[9..];
    failing.fail_index = failing.alloc_index;
    try testing.expectError(error.OutOfMemory, s.feed(&bytes));
    failing.fail_index = std.math.maxInt(usize);
    try testing.expectEqual(Session.Event.ready, (try s.feed(&bytes)).?);
    try testing.expect(s.supports(.limits));
}
