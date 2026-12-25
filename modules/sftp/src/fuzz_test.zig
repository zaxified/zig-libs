// SPDX-License-Identifier: MIT

//! Fuzz harnesses: the codec, a session fed by a hostile server, whole
//! transfers against the server in memory, and the server fed by a hostile
//! client.
//!
//! Driver: `SFTP_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver; `_ONLY`,
//! `_MS`, `_SEEDFILE`, `_INPUT` as documented there). Each harness is generic
//! over its source of choices, so `std.testing.fuzz` runs the same body from a
//! script.

const std = @import("std");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const testkit = @import("testkit");
const driver = testkit.fuzz.driver;
const ScriptSource = testkit.fuzz.ScriptSource;
const sftp = @import("root.zig");
const wire = sftp.wire;
const Session = sftp.Session;
const Client = sftp.Client;
const FileSystem = sftp.FileSystem;
const TestServer = @import("test_server.zig").Server;

// ── things to say ───────────────────────────────────────────────────────────

const strings = [_][]const u8{
    "", ".", "..", "/", "a", "/home/user", "../../x", "nul\x00", "\xff\xfe", "posix-rename@openssh.com", "limits@openssh.com", "a longer name of a file.tar.gz",
};

fn drawString(comptime S: type, src: *S) []const u8 {
    return strings[src.index(strings.len)];
}

fn drawAttributes(comptime S: type, src: *S, pair_buf: *[64]u8) wire.Attributes {
    var a: wire.Attributes = .{};
    if (src.value(bool)) a.size = src.value(u64);
    if (src.value(bool)) a.owner = .{ .uid = src.value(u32), .gid = src.value(u32) };
    if (src.value(bool)) a.permissions = src.value(u32);
    if (src.value(bool)) a.times = .{ .access = src.value(u32), .modify = src.value(u32) };
    if (src.valueRangeAtMost(u8, 0, 3) == 0)
        a.extended = wire.Pairs.encode(pair_buf, &.{.{ .name = "x@y", .data = drawString(S, src) }}) catch .{};
    return a;
}

/// Any request. `scratch` is what it borrows from beside the pools.
fn drawRequest(comptime S: type, src: *S, scratch: *[64]u8) wire.Request {
    const kinds = comptime std.enums.values(wire.Request.Kind);
    const p = drawString(S, src);
    const q = drawString(S, src);
    return switch (kinds[src.index(kinds.len)]) {
        .open => .{ .open = .{ .path = p, .flags = @bitCast(src.value(u32)), .attributes = drawAttributes(S, src, scratch) } },
        .read => .{ .read = .{ .handle = p, .offset = src.value(u64), .len = src.valueRangeAtMost(u32, 0, 40) } },
        .write => .{ .write = .{ .handle = p, .offset = src.value(u64), .data = q } },
        .setstat => .{ .setstat = .{ .path = p, .attributes = drawAttributes(S, src, scratch) } },
        .lsetstat => .{ .lsetstat = .{ .path = p, .attributes = drawAttributes(S, src, scratch) } },
        .mkdir => .{ .mkdir = .{ .path = p, .attributes = drawAttributes(S, src, scratch) } },
        .fsetstat => .{ .fsetstat = .{ .handle = p, .attributes = drawAttributes(S, src, scratch) } },
        .rename => .{ .rename = .{ .old = p, .new = q } },
        .posix_rename => .{ .posix_rename = .{ .old = p, .new = q } },
        .hardlink => .{ .hardlink = .{ .old = p, .new = q } },
        .symlink => .{ .symlink = .{ .target = p, .link = q } },
        .copy_data => .{ .copy_data = .{ .from = p, .from_offset = src.value(u64), .len = src.value(u64), .to = q, .to_offset = src.value(u64) } },
        .extended => .{ .extended = .{ .name = "vendor", .payload = q } },
        .limits => .limits,
        .users_groups_by_id => ids: {
            for (scratch) |*b| b.* = src.value(u8);
            const n = src.valueRangeAtMost(u8, 0, 8);
            break :ids .{ .users_groups_by_id = .{ .users = .{ .bytes = scratch[0 .. n * 4] }, .groups = .{ .bytes = scratch[n * 4 ..][0 .. src.valueRangeAtMost(u8, 0, 8) * 4] } } };
        },
        inline .close, .lstat, .fstat, .opendir, .readdir, .remove, .rmdir, .realpath, .stat, .readlink, .statvfs, .fstatvfs, .fsync, .expand_path, .home_directory => |k| @unionInit(wire.Request, @tagName(k), p),
    };
}

/// Any answer of the kind asked for.
fn drawResponse(comptime S: type, src: *S, kind: wire.Response.Kind, scratch: *[256]u8) wire.Response {
    return switch (kind) {
        .status => .{ .status = .{ .code = @fromBackingInt(src.valueRangeAtMost(u32, 0, 10)), .message = drawString(S, src) } },
        .handle => .{ .handle = drawString(S, src) },
        .data => .{ .data = drawString(S, src) },
        .names => names: {
            var entries: [3]wire.Entry = undefined;
            var pairs: [3][64]u8 = undefined;
            const n = src.valueRangeAtMost(u8, 0, 3);
            for (entries[0..n], pairs[0..n]) |*e, *b| e.* = .{ .name = drawString(S, src), .long_name = "l", .attributes = drawAttributes(S, src, b) };
            break :names .{ .names = wire.Names.encode(scratch, entries[0..n]) catch .{ .count = 0, .bytes = "" } };
        },
        .attributes => .{ .attributes = drawAttributes(S, src, scratch[0..64]) },
        .extended => .{ .extended = drawString(S, src) },
    };
}

fn damage(comptime S: type, src: *S, buf: []u8, len: usize) usize {
    var n = len;
    for (0..src.valueRangeAtMost(u8, 0, 2)) |_| {
        if (n == 0) break;
        const at = src.index(n);
        switch (src.valueRangeAtMost(u8, 0, 2)) {
            0 => buf[at] = src.value(u8),
            1 => buf[at] ^= @as(u8, 1) << src.value(u3),
            else => buf[at] = 0xff,
        }
    }
    if (src.valueRangeAtMost(u8, 0, 3) == 0) n = src.index(n + 1);
    if (src.valueRangeAtMost(u8, 0, 3) == 0) {
        const extra = @min(buf.len - n, src.valueRangeAtMost(u8, 1, 16));
        src.bytes(buf[n..][0..extra]);
        n += extra;
    }
    return n;
}

// ── the codec ───────────────────────────────────────────────────────────────

/// Whatever a parser accepts is written and read again: the second time octet
/// for octet the same.
fn codecHarness(comptime S: type, src: *S, _: Allocator) anyerror!void {
    var buf: [1024]u8 = undefined;
    var w: Writer = .fixed(&buf);
    var small: [64]u8 = undefined;
    var large: [256]u8 = undefined;
    const way = src.valueRangeAtMost(u8, 0, 3);
    switch (way) {
        0 => try wire.writeRequest(&w, buf.len, src.value(u32), drawRequest(S, src, &small)),
        1 => try wire.writeResponse(&w, buf.len, src.value(u32), drawResponse(S, src, src.value(wire.Response.Kind), &large)),
        2 => try wire.writeVersion(&w, buf.len, .{ .version = src.value(u32), .extensions = try .encode(&large, &.{.{ .name = drawString(S, src), .data = drawString(S, src) }}) }),
        else => {
            const n = src.slice(buf[4..][0..src.valueRangeAtMost(u8, 0, 200)]);
            w.end = 4 + n;
        },
    }
    const clean = src.valueRangeAtMost(u8, 0, 3) == 0;
    const body = buf[4..][0..if (clean) w.end - 4 else damage(S, src, buf[4..], w.end - 4)];

    var one: [2048]u8 = undefined;
    var two: [2048]u8 = undefined;
    var first: Writer = .fixed(&one);
    var second: Writer = .fixed(&two);
    var parsed = false;
    if (wire.parseRequest(body)) |got| {
        parsed = true;
        driver.hit("codec-request");
        got.request.check() catch driver.hit("codec-request-refused");
        try wire.writeRequest(&first, one.len, got.id, got.request);
        const again = try wire.parseRequest(first.buffered()[4..]);
        try testing.expectEqualDeep(got, again);
        try wire.writeRequest(&second, two.len, again.id, again.request);
    } else |_| {}
    if (wire.parseResponse(body)) |got| {
        try testing.expect(!parsed);
        parsed = true;
        driver.hit("codec-response");
        if (got.response == .names) {
            var it = got.response.names.iterator();
            var n: usize = 0;
            while (it.next()) |_| n += 1;
            try testing.expectEqual(@as(usize, got.response.names.count), n);
            if (n > 1) driver.hit("codec-names");
        }
        if (got.response == .extended) {
            _ = wire.StatVfs.parse(got.response.extended) catch {};
            _ = wire.Limits.parse(got.response.extended) catch {};
            _ = wire.UserGroupNames.parse(got.response.extended) catch {};
        }
        try wire.writeResponse(&first, one.len, got.id, got.response);
        const again = try wire.parseResponse(first.buffered()[4..]);
        try testing.expectEqualDeep(got, again);
        try wire.writeResponse(&second, two.len, again.id, again.response);
    } else |_| {}
    if (wire.parseVersion(body)) |got| {
        try testing.expect(!parsed);
        parsed = true;
        driver.hit("codec-hello");
        var it = got.extensions.iterator();
        var n: usize = 0;
        while (it.next()) |_| n += 1;
        try testing.expectEqual(@as(usize, got.extensions.count), n);
        try wire.writeVersion(&first, one.len, got);
        try wire.writeVersion(&second, two.len, try wire.parseVersion(first.buffered()[4..]));
    } else |_| {}
    if (wire.parseInit(body)) |_| {} else |_| {}
    if (!parsed) driver.hit("codec-refused");
    if (clean and way < 3) try testing.expect(parsed);
    try testing.expectEqualSlices(u8, first.buffered(), second.buffered());
}

// ── a session and a hostile server ──────────────────────────────────────────

const Told = union(enum) { ready, answer: struct { u32, u64, wire.Response.Kind }, dropped: u32, orphan: usize, failed: anyerror };

fn tell(event: Session.Event) Told {
    return switch (event) {
        .ready => .ready,
        .answer => |a| .{ .answer = .{ a.id, a.context, a.response } },
        .dropped => |id| .{ .dropped = id },
        .orphan => |h| .{ .orphan = h.slice().len },
    };
}

/// Answers right and wrong, to requests made, abandoned, answered already and
/// never made. The same octets in one piece and in many tell the same story,
/// and the count of places is right all the time.
fn sessionHarness(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    const options: Session.Options = .{ .max_outstanding = src.valueRangeAtMost(u16, 1, 9), .max_packet = 34000 };
    var whole: Session = try .init(gpa, options);
    defer whole.deinit();
    var cut: Session = try .init(gpa, options);
    defer cut.deinit();
    var sink_buf: [1024]u8 = undefined;
    {
        var sink: Writer = .fixed(&sink_buf);
        try whole.start(&sink);
        try cut.start(&sink);
    }
    var ids: [64]u32 = undefined;
    var kinds: [64]wire.Request.Kind = undefined;
    var made: usize = 0;
    var buf: [1200]u8 = undefined;
    var pair_buf: [512]u8 = undefined;
    var alive = true;
    for (0..src.valueRangeAtMost(u8, 1, 60)) |round| {
        var w: Writer = .fixed(&buf);
        if (round == 0) {
            var pairs: [3]wire.Pairs.Pair = undefined;
            for (&pairs) |*p| {
                const e = src.value(wire.Extension);
                p.* = .{ .name = e.wireName(), .data = if (src.valueRangeAtMost(u8, 0, 7) == 0) "7" else e.wireVersion() };
            }
            try wire.writeVersion(&w, buf.len, .{ .extensions = try .encode(&pair_buf, &pairs) });
        } else switch (src.valueRangeAtMost(u8, 0, 3)) {
            0, 1 => {
                if (made == ids.len) continue;
                var small: [64]u8 = undefined;
                const request = drawRequest(S, src, &small);
                var sink: Writer = .fixed(&sink_buf);
                const a = whole.request(&sink, request, round);
                sink = .fixed(&sink_buf);
                const b = cut.request(&sink, request, round);
                if (a) |id| {
                    try testing.expectEqual(id, try b);
                    ids[made] = id;
                    kinds[made] = request;
                    made += 1;
                    if (src.valueRangeAtMost(u8, 0, 3) == 0) {
                        whole.abandon(id);
                        cut.abandon(id);
                    }
                } else |err| {
                    try testing.expectError(err, b);
                    if (err == error.TooManyRequests) driver.hit("session-full");
                }
                continue;
            },
            else => {
                if (made == 0) continue;
                const i = src.index(made);
                var large: [256]u8 = undefined;
                const right = src.valueRangeAtMost(u8, 0, 9) != 0;
                const kind: wire.Response.Kind = if (!right)
                    src.value(wire.Response.Kind)
                else if (src.value(bool)) .status else wire.Request.answer(kinds[i]);
                const id = if (src.valueRangeAtMost(u8, 0, 40) == 0) src.value(u32) else ids[i];
                try wire.writeResponse(&w, buf.len, id, drawResponse(S, src, kind, &large));
                // An answer is good once.
                made -= 1;
                if (src.valueRangeAtMost(u8, 0, 40) != 0) {
                    ids[i] = ids[made];
                    kinds[i] = kinds[made];
                } else made += 1;
            },
        }
        const len = if (src.valueRangeAtMost(u8, 0, 60) == 0) damage(S, src, &buf, w.end) else w.end;
        var bytes: []const u8 = buf[0..len];
        var story: [80]Told = undefined;
        var said: usize = 0;
        while (whole.feed(&bytes) catch |err| failed: {
            story[said] = .{ .failed = err };
            said += 1;
            alive = false;
            break :failed null;
        }) |event| {
            story[said] = tell(event);
            said += 1;
        }
        if (alive) try testing.expectEqual(@as(usize, 0), bytes.len);
        var at: usize = 0;
        var heard: usize = 0;
        feeding: while (at < len) {
            const n = @min(len - at, src.valueRangeAtMost(u8, 1, 30));
            var piece: []const u8 = buf[at..][0..n];
            at += n;
            while (cut.feed(&piece) catch |err| {
                try testing.expect(heard < said);
                try testing.expectEqualDeep(story[heard], Told{ .failed = err });
                heard += 1;
                break :feeding;
            }) |event| {
                try testing.expect(heard < said);
                try testing.expectEqualDeep(story[heard], tell(event));
                heard += 1;
            }
        }
        try testing.expectEqual(said, heard);
        for (story[0..said]) |t| switch (t) {
            .ready => driver.hit("session-ready"),
            .answer => driver.hit("session-answer"),
            .dropped => driver.hit("session-dropped"),
            .orphan => driver.hit("session-orphan"),
            .failed => |err| switch (err) {
                error.UnknownRequest => driver.hit("session-unknown"),
                error.UnexpectedAnswer => driver.hit("session-unexpected"),
                error.MalformedPacket => driver.hit("session-malformed"),
                else => driver.hit("session-other-error"),
            },
        };
        var used: usize = 0;
        for (whole.slots) |slot| used += @intFromBool(slot.used);
        try testing.expectEqual(used, whole.outstanding());
        try testing.expectEqual(whole.outstanding(), cut.outstanding());
        var free: usize = 0;
        var next = whole.free;
        while (next) |i| : (next = whole.slots[i].next_free) {
            try testing.expect(!whole.slots[i].used);
            free += 1;
            try testing.expect(free <= whole.slots.len);
        }
        try testing.expectEqual(whole.available(), free);
        try testing.expect(whole.framer.packet.len <= whole.framer.max_packet);
        if (!alive) return;
    }
}

// ── whole transfers ─────────────────────────────────────────────────────────

fn Picker(comptime S: type) type {
    return struct {
        fn pick(context: *anyopaque, most: usize) usize {
            const src: *S = @ptrCast(@alignCast(context));
            return src.valueRangeAtMost(u32, 0, @intCast(most));
        }
    };
}

const Watch = struct {
    progress: sftp.Progress = .{ .callback = watch },
    stop_at: u64,
    last: u64 = 0,
    grew: bool = true,

    fn watch(p: *sftp.Progress) sftp.Progress.Control {
        const w: *Watch = @fieldParentPtr("progress", p);
        if (p.confirmed <= w.last) w.grew = false;
        w.last = p.confirmed;
        return if (p.confirmed >= w.stop_at) .stop else .go_on;
    }
};

/// A few transfers one after the other over one client, with answers out of
/// order and short, refusals in the middle and stops. What arrives is the
/// file, as far as it is said to have arrived.
fn transferHarness(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var data_buf: [3000]u8 = undefined;
    const data = data_buf[0..src.valueRangeAtMost(u16, 0, data_buf.len)];
    for (data, 0..) |*b, i| b.* = @truncate(i *% 31 ^ (i >> 7));
    var rb: [512]u8 = undefined;
    var server: TestServer = .init(gpa, rb[0..src.valueRangeAtMost(u16, 1, rb.len)]);
    defer server.deinit();
    server.choices = .{ .context = src, .pick = Picker(S).pick };
    try server.put("f", data, 0o100644);
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{ .max_outstanding = src.valueRangeAtMost(u16, 1, 12) });
    defer c.deinit();

    // A little past the end too.
    const end: u16 = @intCast(data.len + 10);
    for (0..src.valueRangeAtMost(u8, 1, 4)) |_| {
        const offset = src.valueRangeAtMost(u16, 0, end);
        const length: ?u64 = if (src.value(bool)) src.valueRangeAtMost(u16, 0, end) else null;
        const bad: ?u64 = if (src.valueRangeAtMost(u8, 0, 2) == 0) src.valueRangeAtMost(u16, 0, end) else null;
        var watch: Watch = .{ .stop_at = if (src.valueRangeAtMost(u8, 0, 3) == 0) src.valueRangeAtMost(u16, 1, end) else std.math.maxInt(u64) };
        const chunk = src.valueRangeAtMost(u32, 1, 700);
        const options: sftp.TransferOptions = .{
            .offset = offset,
            .length = length,
            // At most some hundred requests a run.
            .chunk = @max(chunk, @as(u32, @intCast(data.len / 60))),
            .requests = src.valueRangeAtMost(u16, 0, 20),
            .window = src.valueRangeAtMost(u32, 0, 4000),
            .progress = &watch.progress,
        };
        server.bad_octet = bad;
        const there = data[@min(offset, data.len)..];
        const confirmed = &watch.progress.confirmed;
        if (src.value(bool)) {
            const want = there[0..@intCast(@min(there.len, length orelse there.len))];
            var got_buf: [3100]u8 = undefined;
            var sink: Writer = .fixed(&got_buf);
            if (c.downloadFile("f", &sink, options)) |n| {
                try testing.expectEqual(@as(u64, want.len), n);
                driver.hit("download-complete");
            } else |err| switch (err) {
                error.PermissionDenied => {
                    try testing.expect(sink.end <= bad.? -| offset);
                    try testing.expectEqualStrings("permission_denied", c.last_refusal.text());
                    driver.hit("download-refused");
                },
                error.Stopped => {
                    try testing.expect(sink.end >= watch.stop_at);
                    driver.hit("download-stopped");
                },
                else => return err,
            }
            try testing.expectEqual(@as(u64, sink.end), confirmed.*);
            try testing.expectEqualSlices(u8, want[0..sink.end], sink.buffered());
        } else {
            // Octets that differ from the old ones everywhere.
            var new_buf: [3000]u8 = undefined;
            const new = new_buf[0..data.len];
            for (new, data) |*n, d| n.* = ~d;
            try server.put("g", data, 0o100644);
            const g = &server.nodes.items[server.nodes.items.len - 1];
            var source: Reader = .fixed(new);
            const want: usize = @intCast(@min(new.len, length orelse new.len));
            if (c.uploadFile("g", &source, .{}, options)) |n| {
                try testing.expectEqual(@as(u64, want), n);
                try testing.expectEqual(n, confirmed.*);
                driver.hit("upload-complete");
            } else |err| switch (err) {
                error.RemoteFailure => {
                    try testing.expect(confirmed.* <= bad.? - offset);
                    driver.hit("upload-refused");
                },
                error.Stopped => {
                    try testing.expect(confirmed.* >= watch.stop_at);
                    driver.hit("upload-stopped");
                },
                else => return err,
            }
            const n: usize = @intCast(confirmed.*);
            try testing.expectEqualSlices(u8, new[0..n], g.data.items[@min(offset, g.data.items.len)..][0..n]);
            g.gone = true;
        }
        try testing.expect(watch.grew);
        // The client is good for more, whatever happened.
        server.bad_octet = null;
        try testing.expectEqual(@as(?u64, data.len), (try c.stat("f")).size);
    }
    // Every file was closed, those of failed transfers too: the answers to
    // their CLOSEs may still be on the way.
    while (c.session.outstanding() != 0) _ = try c.stat("f");
    try testing.expectEqual(@as(usize, 0), server.openHandles());
}

// ── the server and a hostile client ─────────────────────────────────────────

/// A file system that answers by lot, the same each time for the same seed,
/// and notes what is open. What the server must never do to a file system is
/// an assertion here.
const Lottery = struct {
    state: u64,
    nodes: [512]struct { open: bool = false, dir: bool = false } = @splat(.{}),
    given: usize = 0,
    faults: usize = 0,

    const E = FileSystem.Error;
    const long: [33000]u8 = @splat('n');

    fn next(l: *Lottery, below: u64) u64 {
        l.state = std.hash.int(l.state +% 0x9e3779b97f4a7c15);
        return l.state % below;
    }

    fn self(c: *anyopaque) *Lottery {
        return @ptrCast(@alignCast(c));
    }

    fn fault(l: *Lottery, what: bool) void {
        if (what) l.faults += 1;
    }

    fn lot(l: *Lottery) E!void {
        const errors = [_]E{ error.NoSuchFile, error.PermissionDenied, error.RemoteFailure, error.EndOfFile, error.FileAlreadyExists, error.NoSpaceLeft, error.UnsupportedOperation };
        const n = l.next(200);
        if (n == 0) return error.Canceled;
        if (n < 40) return errors[@intCast(n % errors.len)];
    }

    fn path(c: *anyopaque, p: []const u8) *Lottery {
        const l = self(c);
        l.fault(std.mem.findScalar(u8, p, 0) != null);
        return l;
    }

    fn used(c: *anyopaque, node: usize, dir: bool) *Lottery {
        const l = self(c);
        l.fault(node >= l.given or !l.nodes[node].open or l.nodes[node].dir != dir);
        return l;
    }

    fn count(l: *const Lottery) usize {
        var n: usize = 0;
        for (l.nodes[0..l.given]) |node| n += @intFromBool(node.open);
        return n;
    }

    fn give(l: *Lottery, dir: bool) E!usize {
        try l.lot();
        l.nodes[l.given] = .{ .open = true, .dir = dir };
        l.given += 1;
        return l.given - 1;
    }

    fn attributes(l: *Lottery) E!wire.Attributes {
        try l.lot();
        return .{ .size = l.next(1 << 40), .permissions = @intCast(l.next(1 << 17)), .times = .{ .access = 1, .modify = @intCast(l.next(1 << 32)) } };
    }

    fn open(c: *anyopaque, p: []const u8, _: wire.OpenFlags, _: wire.Attributes) E!usize {
        return path(c, p).give(false);
    }
    fn openDir(c: *anyopaque, p: []const u8) E!usize {
        return path(c, p).give(true);
    }
    fn close(c: *anyopaque, node: usize) E!void {
        const l = used(c, node, false);
        l.nodes[node].open = false;
        return l.lot();
    }
    fn closeDir(c: *anyopaque, node: usize) E!void {
        const l = used(c, node, true);
        l.nodes[node].open = false;
        return l.lot();
    }
    fn read(c: *anyopaque, node: usize, buffer: []u8, _: u64) E!usize {
        const l = used(c, node, false);
        l.fault(buffer.len == 0);
        try l.lot();
        @memset(buffer, 'd');
        return @intCast(l.next(buffer.len + 1));
    }
    fn write(c: *anyopaque, node: usize, _: []const u8, _: u64) E!void {
        return used(c, node, false).lot();
    }
    fn nextEntry(c: *anyopaque, node: usize) E!?wire.Entry {
        const l = used(c, node, true);
        try l.lot();
        if (l.next(20) == 0) return null;
        const len = switch (l.next(40)) {
            0 => l.next(long.len),
            1...9 => l.next(2000),
            else => l.next(20),
        };
        return .{ .name = long[0..@intCast(len)], .long_name = "", .attributes = try l.attributes() };
    }
    fn fstat(c: *anyopaque, node: usize) E!wire.Attributes {
        return used(c, node, false).attributes();
    }
    fn fsetstat(c: *anyopaque, node: usize, _: wire.Attributes) E!void {
        return used(c, node, false).lot();
    }
    fn fsync(c: *anyopaque, node: usize) E!void {
        return used(c, node, false).lot();
    }
    fn volume(l: *Lottery) E!wire.StatVfs {
        try l.lot();
        return std.mem.zeroes(wire.StatVfs);
    }
    fn fstatvfs(c: *anyopaque, node: usize) E!wire.StatVfs {
        return used(c, node, false).volume();
    }
    fn statvfs(c: *anyopaque, p: []const u8) E!wire.StatVfs {
        return path(c, p).volume();
    }
    fn stat(c: *anyopaque, p: []const u8) E!wire.Attributes {
        return path(c, p).attributes();
    }
    fn setstat(c: *anyopaque, p: []const u8, _: wire.Attributes) E!void {
        return path(c, p).lot();
    }
    fn one(c: *anyopaque, p: []const u8) E!void {
        return path(c, p).lot();
    }
    fn two(c: *anyopaque, p: []const u8, q: []const u8) E!void {
        _ = path(c, p);
        return path(c, q).lot();
    }
    fn name(c: *anyopaque, p: []const u8) E![]const u8 {
        const l = path(c, p);
        try l.lot();
        return long[0..@intCast(if (l.next(20) == 0) l.next(long.len) else l.next(20))];
    }

    fn byNumber(c: *anyopaque, id: u32) E!?[]const u8 {
        const l = self(c);
        try l.lot();
        if (id % 3 == 0) return null;
        return long[0..@intCast(l.next(if (id % 50 == 1) long.len else 20))];
    }

    const everything: FileSystem.VTable = .{
        .userName = byNumber,
        .groupName = byNumber,
        .open = open,
        .close = close,
        .read = read,
        .write = write,
        .fstat = fstat,
        .fsetstat = fsetstat,
        .stat = stat,
        .lstat = stat,
        .setstat = setstat,
        .openDir = openDir,
        .nextEntry = nextEntry,
        .closeDir = closeDir,
        .mkdir = setstat,
        .rmdir = one,
        .remove = one,
        .rename = two,
        .symlink = two,
        .readlink = name,
        .realpath = name,
        .posixRename = two,
        .hardlink = two,
        .fsync = fsync,
        .lsetstat = setstat,
        .statvfs = statvfs,
        .fstatvfs = fstatvfs,
    };
    const nothing: FileSystem.VTable = .{};
};

fn withHandle(request: wire.Request, handle: []const u8) ?wire.Request {
    var r = request;
    switch (r) {
        .close, .readdir, .fstat, .fsync, .fstatvfs => |*h| h.* = handle,
        inline .read, .write, .fsetstat => |*q| q.handle = handle,
        else => return null,
    }
    return r;
}

/// Requests right and wrong, with handles that are open, closed and made up.
/// The same octets in one piece and in many get the same answers; every
/// request gets one, with its id; handles come back only once; the file
/// system hears of no handle that is not open and no path with a NUL, and in
/// the end everything is closed.
fn serverHarness(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    const seed = src.value(u64);
    var worlds: [2]Lottery = .{ .{ .state = seed }, .{ .state = seed } };
    const bare = src.valueRangeAtMost(u8, 0, 15) == 0;
    const options: sftp.Server.Options = .{
        .max_packet = 34000,
        .max_handles = src.valueRangeAtMost(u16, 1, 5),
        .max_read = src.valueRangeAtMost(u32, 1, 50),
    };
    var servers: [2]sftp.Server = undefined;
    var ready: usize = 0;
    defer for (servers[0..ready]) |*s| s.deinit();
    for (&servers, &worlds) |*s, *world| {
        s.* = try .init(gpa, .{ .context = world, .vtable = if (bare) &Lottery.nothing else &Lottery.everything }, options);
        ready += 1;
    }
    const out = try gpa.alloc(u8, 2 * 80_000);
    defer gpa.free(out);

    const Known = struct { handle: [8]u8, open: bool, dir: bool };
    var known: [64]Known = undefined;
    var known_len: usize = 0;
    // Whether every packet so far went out as it was written.
    var exact = true;
    for (0..src.valueRangeAtMost(u8, 1, 60)) |round| {
        var buf: [1200]u8 = undefined;
        var w: Writer = .fixed(&buf);
        var small: [64]u8 = undefined;
        var request = drawRequest(S, src, &small);
        var held: ?usize = null;
        if (round == 0) {
            try wire.writeInit(&w, buf.len, .{ .version = if (src.valueRangeAtMost(u8, 0, 40) == 0) src.valueRangeAtMost(u32, 0, 5) else 3 });
        } else {
            if (known_len != 0 and src.valueRangeAtMost(u8, 0, 5) != 0) {
                const i = src.index(known_len);
                if (withHandle(request, &known[i].handle)) |r| {
                    request = r;
                    held = i;
                }
            }
            try wire.writeRequest(&w, buf.len, @intCast(round), request);
        }
        var len = w.end;
        if (src.valueRangeAtMost(u8, 0, 30) == 0) {
            len = damage(S, src, &buf, len);
            exact = false;
        }

        var ends: [2]?anyerror = .{ null, null };
        var outs: [2]Writer = .{ .fixed(out[0..80_000]), .fixed(out[80_000..]) };
        var at: usize = 0;
        while (at < len and ends[0] == null) {
            var bytes: []const u8 = buf[at..len];
            at = len;
            while (servers[0].feed(&bytes, &outs[0]) catch |err| failed: {
                ends[0] = err;
                break :failed false;
            }) {}
            if (ends[0] == null) try testing.expectEqual(@as(usize, 0), bytes.len);
        }
        at = 0;
        while (at < len and ends[1] == null) {
            const n = @min(len - at, src.valueRangeAtMost(u8, 1, 30));
            var bytes: []const u8 = buf[at..][0..n];
            at += n;
            while (servers[1].feed(&bytes, &outs[1]) catch |err| failed: {
                ends[1] = err;
                break :failed false;
            }) {}
        }
        try testing.expectEqual(ends[0], ends[1]);
        try testing.expectEqualSlices(u8, outs[0].buffered(), outs[1].buffered());
        for (&worlds, &servers) |*world, *s| {
            try testing.expectEqual(@as(usize, 0), world.faults);
            var used: usize = 0;
            for (s.handles) |slot| used += @intFromBool(slot.what != .nothing);
            try testing.expectEqual(used, world.count());
        }
        if (ends[0]) |err| {
            switch (err) {
                error.Canceled => driver.hit("server-canceled"),
                error.MalformedPacket => driver.hit("server-malformed"),
                error.PacketTooLong => driver.hit("server-too-long"),
                error.UnsupportedVersion => driver.hit("server-version"),
                else => driver.hit("server-other-error"),
            }
            if (exact) try testing.expect(err == error.Canceled or (round == 0 and err == error.UnsupportedVersion));
            var nothing: []const u8 = "";
            try testing.expectError(error.SessionBroken, servers[0].feed(&nothing, &outs[0]));
            break;
        }
        const answer = outs[0].buffered();
        if (!exact or round == 0) {
            if (answer.len == 0) driver.hit("server-waits");
            continue;
        }
        try testing.expectEqual(answer.len - 4, std.mem.readInt(u32, answer[0..4], .big));
        try testing.expect(answer.len <= 34000);
        const got = try wire.parseResponse(answer[4..]);
        try testing.expectEqual(@as(u32, @intCast(round)), got.id);
        const refused = got.response == .status and got.response.status.code != .ok;
        if (!refused) try testing.expectEqual(wire.Request.answer(request), std.meta.activeTag(got.response));
        if (request == .users_groups_by_id and got.response == .extended) {
            const names: wire.UserGroupNames = try .parse(got.response.extended);
            try testing.expectEqual(request.users_groups_by_id.users.count(), names.users.count());
            try testing.expectEqual(request.users_groups_by_id.groups.count(), names.groups.count());
            driver.hit("server-id-names");
        }
        if (bare) {
            if (request != .limits) try testing.expect(refused);
            driver.hit("server-bare");
            continue;
        }
        if (held) |i| {
            if (!known[i].open) {
                try testing.expect(refused);
                driver.hit("server-stale-handle");
            } else switch (request) {
                .close => known[i].open = false,
                .readdir => if (got.response == .names) {
                    try testing.expect(known[i].dir);
                    try testing.expect(got.response.names.count != 0 and got.response.names.count <= sftp.Server.max_names);
                    driver.hit("server-names");
                },
                .read => |q| if (got.response == .data) {
                    try testing.expect(!known[i].dir and got.response.data.len <= @min(q.len, options.max_read));
                    driver.hit("server-data");
                },
                else => if (!refused) driver.hit("server-handle-used"),
            }
        } else if (withHandle(request, "") != null) {
            try testing.expect(refused);
            driver.hit("server-made-up-handle");
        }
        if (got.response == .handle) {
            const handle = got.response.handle;
            try testing.expectEqual(@as(usize, 8), handle.len);
            for (known[0..known_len]) |k| try testing.expect(!std.mem.eql(u8, &k.handle, handle));
            known[known_len] = .{ .handle = handle[0..8].*, .open = true, .dir = request == .opendir };
            known_len += 1;
        } else if (request == .open and worlds[0].count() == options.max_handles) driver.hit("server-table-full");
    }
    while (ready != 0) {
        ready -= 1;
        servers[ready].deinit();
        try testing.expectEqual(@as(usize, 0), worlds[ready].count());
        try testing.expectEqual(@as(usize, 0), worlds[ready].faults);
    }
}

// ── drivers ─────────────────────────────────────────────────────────────────

fn codecSmith(_: void, smith: *std.testing.Smith) anyerror!void {
    var script: [1024]u8 = undefined;
    const len = smith.slice(&script);
    var src: ScriptSource = .init(script[0..len]);
    try codecHarness(ScriptSource, &src, testing.allocator);
}

fn sessionSmith(_: void, smith: *std.testing.Smith) anyerror!void {
    var script: [1024]u8 = undefined;
    const len = smith.slice(&script);
    var src: ScriptSource = .init(script[0..len]);
    try sessionHarness(ScriptSource, &src, testing.allocator);
}

fn transferSmith(_: void, smith: *std.testing.Smith) anyerror!void {
    var script: [1024]u8 = undefined;
    const len = smith.slice(&script);
    var src: ScriptSource = .init(script[0..len]);
    try transferHarness(ScriptSource, &src, testing.allocator);
}

fn serverSmith(_: void, smith: *std.testing.Smith) anyerror!void {
    var script: [1024]u8 = undefined;
    const len = smith.slice(&script);
    var src: ScriptSource = .init(script[0..len]);
    try serverHarness(ScriptSource, &src, testing.allocator);
}

fn seeded(comptime harness: anytype, seeds: usize) !void {
    for (0..seeds) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        harness(driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
}

test "fuzz: codec" {
    try testing.fuzz({}, codecSmith, .{});
}
test "fuzz: session" {
    try testing.fuzz({}, sessionSmith, .{});
}
test "fuzz: transfers" {
    try testing.fuzz({}, transferSmith, .{});
}
test "fuzz: server" {
    try testing.fuzz({}, serverSmith, .{});
}

test "fuzz driver: SFTP_FUZZ" {
    try driver.runAll(.{
        .{ codecHarness, driver.Options{ .prefix = "SFTP_FUZZ", .name = "codec" } },
        .{ sessionHarness, driver.Options{ .prefix = "SFTP_FUZZ", .name = "session", .scale = 2 } },
        .{ transferHarness, driver.Options{ .prefix = "SFTP_FUZZ", .name = "transfers", .scale = 20 } },
        .{ serverHarness, driver.Options{ .prefix = "SFTP_FUZZ", .name = "server", .scale = 4 } },
    });
}

test "fuzz harnesses over a few hundred seeds each" {
    try seeded(codecHarness, 1000);
    try seeded(sessionHarness, 500);
    try seeded(transferHarness, 200);
    try seeded(serverHarness, 500);
}
