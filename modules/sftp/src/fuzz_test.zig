// SPDX-License-Identifier: MIT

//! Fuzz harnesses: the codec, a session fed by a hostile server, and whole
//! transfers against the server in memory.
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
const Server = @import("test_server.zig").Server;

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
        try testing.expect(whole.packet.len <= whole.max_packet);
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
    var server: Server = .init(gpa, rb[0..src.valueRangeAtMost(u16, 1, rb.len)]);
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

test "fuzz driver: SFTP_FUZZ" {
    try driver.runAll(.{
        .{ codecHarness, driver.Options{ .prefix = "SFTP_FUZZ", .name = "codec" } },
        .{ sessionHarness, driver.Options{ .prefix = "SFTP_FUZZ", .name = "session", .scale = 2 } },
        .{ transferHarness, driver.Options{ .prefix = "SFTP_FUZZ", .name = "transfers", .scale = 20 } },
    });
}

test "fuzz harnesses over a few hundred seeds each" {
    try seeded(codecHarness, 1000);
    try seeded(sessionHarness, 500);
    try seeded(transferHarness, 200);
}
