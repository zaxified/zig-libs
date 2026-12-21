// SPDX-License-Identifier: MIT

const std = @import("std");
const minisign = @import("minisign");
const http = @import("http");
const selfupdate = @import("root.zig");
const Updater = selfupdate.Updater;
const testing = std.testing;
const io = testing.io;

/// A directory with a program in it, a source and a state.
const Trial = struct {
    tmp: testing.TmpDir,
    arena: std.heap.ArenaAllocator,
    root: []const u8 = "",
    key: minisign.KeyPair = undefined,
    key_text: []const u8 = "",
    source: []const u8 = "",

    const released = 1_800_000_000;

    fn init(t: *Trial) !void {
        t.* = .{ .tmp = testing.tmpDir(.{ .iterate = true }), .arena = .init(testing.allocator) };
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        t.root = try t.a().dupe(u8, buf[0..try t.tmp.dir.realPath(io, &buf)]);
        t.source = try t.a().print("{s}/source", .{t.root});
        try t.tmp.dir.createDirPath(io, "source");
        try t.tmp.dir.createDirPath(io, "app");
        try t.write("app/shop", "version 1.0.0");
        minisign.KeyPair.generate(&t.key, io);
        t.key_text = try keyText(t.a(), &t.key);
    }
    fn deinit(t: *Trial) void {
        t.tmp.cleanup();
        t.arena.deinit();
    }
    fn a(t: *Trial) std.mem.Allocator {
        return t.arena.allocator();
    }
    fn write(t: *Trial, path: []const u8, text: []const u8) !void {
        try t.tmp.dir.writeFile(io, .{ .sub_path = path, .data = text, .flags = .{ .permissions = .executable_file } });
    }
    fn read(t: *Trial, path: []const u8) ![]const u8 {
        return t.tmp.dir.readFileAlloc(io, path, t.a(), .limited(1 << 20));
    }
    fn exists(t: *Trial, path: []const u8) bool {
        t.tmp.dir.access(io, path, .{}) catch return false;
        return true;
    }
    fn options(t: *Trial, version: []const u8) selfupdate.Options {
        return .{
            .app = "shop",
            .version = version,
            .source = t.source,
            .public_keys = t.a().dupe([]const u8, &.{t.key_text}) catch unreachable,
            .target = "x86_64-linux",
            .program = t.a().print("{s}/app/shop", .{t.root}) catch unreachable,
            .now = released + 10,
            .retry_ms = 1,
        };
    }
    fn updaterWith(t: *Trial, o: selfupdate.Options) !Updater {
        return .init(testing.allocator, io, o, try t.a().print("{s}/state", .{t.root}));
    }
    fn updater(t: *Trial, version: []const u8) !Updater {
        return t.updaterWith(t.options(version));
    }
    fn release(t: *Trial, version: []const u8) !selfupdate.Release {
        const path = try t.a().print("built-{s}", .{version});
        try t.write(path, try t.a().print("version {s}", .{version}));
        const full = try t.a().print("{s}/{s}", .{ t.root, path });
        return .{
            .app = "shop",
            .version = version,
            .released = released,
            .files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = full }}),
        };
    }
    fn publishWith(t: *Trial, key: *const minisign.KeyPair, r: *const selfupdate.Release) !void {
        var dir = try t.tmp.dir.openDir(io, "source", .{});
        defer dir.close(io);
        try selfupdate.publish(testing.allocator, io, key, r, dir);
    }
    fn publish(t: *Trial, version: []const u8) !void {
        const r = try t.release(version);
        return t.publishWith(&t.key, &r);
    }
    /// A manifest as it stands, signed by the program's key.
    fn manifest(t: *Trial, text: []const u8) !void {
        try t.write("source/manifest.json", text);
        try t.write("source/manifest.json.minisig", try selfupdate.signManifest(t.a(), &t.key, text, "x"));
    }
};

fn keyText(a: std.mem.Allocator, key: *const minisign.KeyPair) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    try minisign.writePublicKeyFile(&out.writer, "x", key.publicKey());
    var lines = std.mem.splitScalar(u8, out.written(), '\n');
    _ = lines.next();
    return lines.next().?;
}

test "from a folder: offered, downloaded, installed by the next start, confirmed" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    var r = try t.release("1.1.0");
    r.notes = "Nové sestavy";
    try t.publishWith(&t.key, &r);
    {
        var u = try t.updater("1.0.0");
        defer u.deinit();
        try testing.expectEqual(.run, try u.begin());
        const offer = (try u.check(t.a())).?;
        try testing.expectEqualStrings("1.1.0", offer.version);
        try testing.expectEqualStrings("Nové sestavy", offer.notes);
        try testing.expectEqual(Trial.released, offer.released);
        try testing.expect(!offer.required);
        var done: std.atomic.Value(u64) = .init(0);
        try u.download(&offer, &done);
        try testing.expectEqual(offer.file.size, done.raw);
        try testing.expectEqualStrings("version 1.0.0", try t.read("app/shop"));
        // again: it is there
        try u.download(&offer, &done);
        try testing.expectEqual(offer.file.size, done.raw);
    }
    {
        var u = try t.updater("1.0.0");
        defer u.deinit();
        try testing.expectEqual(.restart, try u.begin());
    }
    try testing.expectEqualStrings("version 1.1.0", try t.read("app/shop"));
    try testing.expectEqualStrings("version 1.0.0", try t.read("app/shop.1.0.0.old"));
    try testing.expect(!t.exists("app/shop.new"));
    if (std.Io.File.Permissions.has_executable_bit)
        try testing.expect((try t.tmp.dir.statFile(io, "app/shop", .{})).permissions.toMode() & 0o100 != 0);
    {
        var u = try t.updater("1.1.0");
        defer u.deinit();
        try testing.expectEqual(.run, try u.begin());
        try testing.expect(t.exists("app/shop.1.0.0.old"));
        u.confirm();
        try testing.expect(!t.exists("app/shop.1.0.0.old"));
        try testing.expectEqual(null, try u.check(t.a()));
        // confirmed: no number of starts brings the old one back
        for (0..5) |_| try testing.expectEqual(.run, try u.begin());
    }
}

test "installed at once" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    try testing.expectError(error.NothingReady, u.install());
    const offer = (try u.check(t.a())).?;
    try u.download(&offer, null);
    try u.install();
    try testing.expectEqualStrings("version 1.1.0", try t.read("app/shop"));
    try testing.expectError(error.NothingReady, u.install());
}

test "a version that never confirms is taken back and not offered again" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    {
        var u = try t.updater("1.0.0");
        defer u.deinit();
        try u.download(&(try u.check(t.a())).?, null);
        try u.install();
    }
    for (0..3) |i| {
        var u = try t.updater("1.1.0");
        defer u.deinit();
        try testing.expectEqual(@as(selfupdate.Begin, if (i < 2) .run else .restart), try u.begin());
    }
    try testing.expectEqualStrings("version 1.0.0", try t.read("app/shop"));
    {
        var u = try t.updater("1.0.0");
        defer u.deinit();
        try testing.expectEqual(.run, try u.begin());
        try testing.expectEqual(null, try u.check(t.a()));
    }
    // the corrected one is
    try t.publish("1.1.1");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    try testing.expectEqualStrings("1.1.1", (try u.check(t.a())).?.version);
}

test "review 2026-12-21: the state file names no file to bring back; confirm deletes only its own" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    {
        var u = try t.updater("1.0.0");
        defer u.deinit();
        try u.download(&(try u.check(t.a())).?, null);
        try u.install();
    }
    // somebody writes the state: the version before is "victim"
    const state = try t.read("state/update.json");
    const at = std.mem.find(u8, state, "shop.1.0.0.old").?;
    try t.write("state/update.json", try std.mem.concat(t.a(), u8, &.{ state[0..at], "victim", state[at + "shop.1.0.0.old".len ..] }));
    try t.write("app/victim", "not a program");
    for (0..3) |_| {
        var u = try t.updater("1.1.0");
        defer u.deinit();
        try testing.expectEqual(.run, try u.begin());
    }
    try testing.expectEqualStrings("version 1.1.0", try t.read("app/shop"));
    try testing.expectEqualStrings("not a program", try t.read("app/victim"));
    // confirm: the old program goes, files of other owners that look alike stay
    try t.write("app/shop.config.old", "x");
    try t.write("app/shop.1.0.old", "x");
    try t.write("app/shop.bad.old", "x");
    var u = try t.updater("1.1.0");
    defer u.deinit();
    u.confirm();
    try testing.expect(!t.exists("app/shop.1.0.0.old"));
    try testing.expect(!t.exists("app/shop.bad.old"));
    try testing.expect(t.exists("app/shop.config.old"));
    try testing.expect(t.exists("app/shop.1.0.old"));
}

test "a file that is another version than its manifest says is installed once" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    for (0..2) |i| {
        // (what starts says 1.0.0 every time)
        var u = try t.updater("1.0.0");
        defer u.deinit();
        try testing.expectEqual(.run, try u.begin());
        const offer = try u.check(t.a());
        if (i == 1) return testing.expectEqual(null, offer);
        try u.download(&offer.?, null);
        try u.install();
    }
}

test "only what a key of the program signed" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    var u = try t.updater("1.0.0");
    defer u.deinit();
    try testing.expectError(error.Unreachable, u.check(t.a()));
    try t.publish("1.1.0");
    const text = try t.read("source/manifest.json");
    const signature = try t.read("source/manifest.json.minisig");
    _ = (try u.check(t.a())).?;

    // every byte of the manifest counts
    var i: usize = 0;
    while (i < text.len) : (i += 7) {
        const bad = try t.a().dupe(u8, text);
        bad[i] ^= 1;
        try t.write("source/manifest.json", bad);
        try testing.expectError(error.BadSignature, u.check(t.a()));
    }
    try t.write("source/manifest.json", text);
    i = 0;
    while (i < signature.len) : (i += 40) {
        try t.write("source/manifest.json.minisig", signature[0..i]);
        try testing.expectError(error.BadSignature, u.check(t.a()));
    }
    try t.tmp.dir.deleteFile(io, "source/manifest.json.minisig");
    try testing.expectError(error.Unreachable, u.check(t.a()));

    // another key, and another key under the right number
    var other: minisign.KeyPair = undefined;
    minisign.KeyPair.generate(&other, io);
    try t.write("source/manifest.json.minisig", try selfupdate.signManifest(t.a(), &other, text, "x"));
    try testing.expectError(error.BadSignature, u.check(t.a()));
    other.key_number = t.key.key_number;
    try t.write("source/manifest.json.minisig", try selfupdate.signManifest(t.a(), &other, text, "x"));
    try testing.expectError(error.BadSignature, u.check(t.a()));
}

test "a key is changed over one release that knows both" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    var second: minisign.KeyPair = undefined;
    minisign.KeyPair.generate(&second, io);
    const r = try t.release("1.2.0");
    try t.publishWith(&second, &r);
    {
        var u = try t.updater("1.0.0"); // the old key only
        defer u.deinit();
        try testing.expectError(error.BadSignature, u.check(t.a()));
    }
    var o = t.options("1.1.0");
    o.public_keys = &.{ t.key_text, try keyText(t.a(), &second) };
    var u = try t.updaterWith(o);
    defer u.deinit();
    try testing.expectEqualStrings("1.2.0", (try u.check(t.a())).?.version);
}

test "versions: not older, not older than seen, required" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const of =
        \\{{"format":1,"app":"shop","version":"{s}","min_version":{s},"future":{{"x":[1]}},"files":[{{"target":"x86_64-linux","name":"f","size":1,"sha256":"{s}"}}]}}
    ;
    const hash: [64]u8 = @splat('0');
    const Case = struct { manifest: []const u8, min: []const u8 = "null", running: []const u8 = "1.5.0", want: anyerror!?bool };
    // in this order: the state remembers the highest one
    for ([_]Case{
        .{ .manifest = "1.5.0", .want = null },
        .{ .manifest = "1.4.9", .want = null },
        .{ .manifest = "1.10.0", .want = false },
        .{ .manifest = "1.10.0-rc.1", .want = error.Downgrade },
        .{ .manifest = "1.9.0", .want = error.Downgrade },
        .{ .manifest = "1.9.0", .running = "1.9.0", .want = null },
        .{ .manifest = "1.10.0", .min = "\"1.5.0\"", .want = false },
        .{ .manifest = "1.10.0", .min = "\"1.5.1\"", .want = true },
        .{ .manifest = "1.10", .want = error.BadManifest },
        .{ .manifest = "1.11.0", .min = "\"x\"", .want = error.BadManifest },
    }) |c| {
        errdefer std.debug.print("{s} for {s}\n", .{ c.manifest, c.running });
        try t.manifest(try t.a().print(of, .{ c.manifest, c.min, &hash }));
        var u = try t.updater(c.running);
        defer u.deinit();
        if (c.want) |want| {
            const got = try u.check(t.a());
            try testing.expectEqual(want, if (got) |g| g.required else null);
        } else |e| try testing.expectError(e, u.check(t.a()));
    }
}

test "manifests that are refused" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const file =
        \\"files":[{"target":"x86_64-linux","name":"f","size":1,"sha256":"0000000000000000000000000000000000000000000000000000000000000000"}]
    ;
    const Case = struct { []const u8, anyerror };
    for ([_]Case{
        .{ "", error.BadManifest },
        .{ "{\"app\":\"shop\",\"version\":\"2.0.0\"}", error.BadManifest },
        .{ "{\"format\":2,\"anything\":1}", error.BadManifest },
        .{ "{\"app\":\"other\",\"version\":\"2.0.0\"," ++ file ++ "}", error.OtherApp },
        .{ "{\"app\":\"shop\",\"version\":\"2.0.0\",\"expires\":1800000010," ++ file ++ "}", error.Stale },
        .{ "{\"app\":\"shop\",\"version\":\"2.0.0\",\"files\":[]}", error.NoBuild },
        .{ try t.a().print("{{\"app\":\"shop\",\"version\":\"2.0.0\",{s}}}", .{try std.mem.replaceOwned(u8, t.a(), file, "\"f\"", "\"../f\"")}), error.BadManifest },
        .{ try t.a().print("{{\"app\":\"shop\",\"version\":\"2.0.0\",{s}}}", .{try std.mem.replaceOwned(u8, t.a(), file, "\"size\":1", "\"size\":999999999999")}), error.BadManifest },
        .{ try t.a().print("{{\"app\":\"shop\",\"version\":\"2.0.0\",{s}}}", .{try std.mem.replaceOwned(u8, t.a(), file, "0000\"", "\"")}), error.BadManifest },
    }) |c| {
        errdefer std.debug.print("{s}\n", .{c[0]});
        try t.manifest(c[0]);
        var u = try t.updater("1.0.0");
        defer u.deinit();
        try testing.expectError(c[1], u.check(t.a()));
    }
    // a second before its end it is good
    try t.manifest("{\"app\":\"shop\",\"version\":\"2.0.0\",\"expires\":1800000011," ++ file ++ "}");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    _ = (try u.check(t.a())).?;
}

test "a download that is not what was signed leaves nothing" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    const name = try t.a().print("source/{s}", .{offer.file.name});
    for ([_][]const u8{ "version 1.1.1", "version 1.1.0+", "version 1.1.", "" }) |text| {
        try t.write(name, text);
        try testing.expectError(error.BadDownload, u.download(&offer, null));
    }
    try t.tmp.dir.deleteFile(io, name);
    try testing.expectError(error.Unreachable, u.download(&offer, null));
    try testing.expect(!t.exists("app/shop.new"));
    try testing.expect(!t.exists("app/shop.new.part"));

    // and one changed after it: not installed, the program runs on
    try t.write(name, "version 1.1.0");
    try u.download(&offer, null);
    try t.write("app/shop.new", "version 6.6.6");
    try testing.expectError(error.NothingReady, u.install());
    try testing.expectEqual(.run, try u.begin());
    try testing.expectEqualStrings("version 1.0.0", try t.read("app/shop"));
    try testing.expect(!t.exists("app/shop.new"));
}

test "longer than a buffer" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const big = try t.a().alloc(u8, 3 * 64 * 1024);
    for (big, 0..) |*b, i| b.* = @truncate(i *% 31);
    for ([_]usize{ 64 * 1024, big.len, 64 * 1024 + 1 }, [_][]const u8{ "1.1.0", "1.2.0", "1.3.0" }) |n, v| {
        const r = try t.release(v);
        try t.write(try t.a().print("built-{s}", .{v}), big[0..n]);
        try t.publishWith(&t.key, &r);
        var u = try t.updater("1.0.0");
        defer u.deinit();
        try u.download(&(try u.check(t.a())).?, null);
        try u.install();
        try testing.expectEqualSlices(u8, big[0..n], try t.read("app/shop"));
    }
}

test "a copy of the program that downloads is not disturbed" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    {
        const f = try t.tmp.dir.createFile(io, "app/shop.new.part", .{ .lock = .exclusive });
        defer f.close(io);
        try testing.expectError(error.Busy, u.download(&offer, null));
        try testing.expect(t.exists("app/shop.new.part"));
    }
    // one that ended in the middle is
    try u.download(&offer, null);
}

test "a directory that cannot be written" {
    if (!std.Io.File.Permissions.has_executable_bit or std.os.linux.geteuid() == 0) return error.SkipZigTest;
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    var dir = try t.tmp.dir.openDir(io, "app", .{ .iterate = true });
    defer dir.close(io);
    try dir.setPermissions(io, .fromMode(0o555));
    defer dir.setPermissions(io, .fromMode(0o755)) catch {};
    try testing.expectError(error.NotWritable, u.download(&offer, null));
    try testing.expectEqual(.run, try u.begin());
}

test "a damaged state is an empty one" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    for ([_][]const u8{ "", "{", "[]", "{\"pending\":1}", "\x00\xff" }) |text| {
        try t.write("state/update.json", text);
        try testing.expectEqual(.run, try u.begin());
        try testing.expectEqualStrings("1.1.0", (try u.check(t.a())).?.version);
    }
}

test "options that are not" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    var o = t.options("1.0");
    try testing.expectError(error.BadOptions, t.updaterWith(o));
    o = t.options("1.0.0");
    o.app = "a/b";
    try testing.expectError(error.BadOptions, t.updaterWith(o));
    o = t.options("1.0.0");
    o.public_keys = &.{};
    try testing.expectError(error.BadOptions, t.updaterWith(o));
    o.public_keys = &.{"RWQ"};
    try testing.expectError(error.BadOptions, t.updaterWith(o));
    o = t.options("1.0.0");
    o.program = "/nonexistent/x/y";
    try testing.expectError(error.NoPlace, t.updaterWith(o));
}

test "publish: what it refuses" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    var r = try t.release("1.2.0");
    try t.publishWith(&t.key, &r);
    try testing.expectError(error.NotNewer, t.publish("1.2.0"));
    try testing.expectError(error.NotNewer, t.publish("1.1.9"));
    var other: minisign.KeyPair = undefined;
    minisign.KeyPair.generate(&other, io);
    r = try t.release("1.3.0");
    try testing.expectError(error.ForeignManifest, t.publishWith(&other, &r));
    r.app = "other";
    try testing.expectError(error.ForeignManifest, t.publishWith(&t.key, &r));
    r = try t.release("1.3.0");
    r.min_version = "1.4.0";
    try testing.expectError(error.BadRelease, t.publishWith(&t.key, &r));
    r = try t.release("1.3");
    try testing.expectError(error.BadRelease, t.publishWith(&t.key, &r));
    r = try t.release("1.3.0");
    r.files = &.{ r.files[0], r.files[0] };
    try testing.expectError(error.BadRelease, t.publishWith(&t.key, &r));
    r.files = &.{};
    try testing.expectError(error.BadRelease, t.publishWith(&t.key, &r));
}

// ---- over HTTP ---------------------------------------------------------------

/// Serves the trial's source without a socket.
const Web = struct {
    t: *Trial,
    /// What a program's file is answered with instead.
    instead: ?[]const u8 = null,
    missing: []const u8 = "",

    fn trip(ctx: ?*anyopaque, c: *http.Client, req: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
        const w: *Web = @ptrCast(@alignCast(ctx.?));
        const name = std.mem.cutPrefix(u8, req.url.path, "/shop/") orelse return c.synthetic(.{ .status = 404 });
        if (std.mem.eql(u8, name, w.missing)) return c.synthetic(.{ .status = 404, .body = "not here" });
        if (w.instead) |x| if (std.mem.startsWith(u8, name, "shop-")) return c.synthetic(.{ .body = x });
        const path = w.t.a().print("source/{s}", .{name}) catch return error.OutOfMemory;
        return c.synthetic(.{ .body = w.t.read(path) catch return c.synthetic(.{ .status = 404 }) });
    }
};

test "over HTTPS" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    var web: Web = .{ .t = &t };
    for ([_][]const u8{ "https://updates.example/shop", "https://updates.example/shop/" }) |source| {
        var o = t.options("1.0.0");
        o.source = source;
        o.client.round_tripper = .{ .ctx = &web, .round_trip = Web.trip };
        var u = try t.updaterWith(o);
        defer u.deinit();
        for ([_][]const u8{ "manifest.json", "manifest.json.minisig" }) |name| {
            web.missing = name;
            try testing.expectError(error.Unreachable, u.check(t.a()));
        }
        web.missing = "";
        const offer = (try u.check(t.a())).?;
        web.instead = "version 1.1.1";
        try testing.expectError(error.BadDownload, u.download(&offer, null));
        web.instead = null;
        web.missing = offer.file.name;
        try testing.expectError(error.Unreachable, u.download(&offer, null));
        web.missing = "";
        try u.download(&offer, null);
        try testing.expectEqualStrings("version 1.1.0", try t.read("app/shop.new"));
        try t.tmp.dir.deleteFile(io, "app/shop.new");
    }
    var o = t.options("1.0.0");
    o.source = "https://updates.example/nothing";
    o.client.round_tripper = .{ .ctx = &web, .round_trip = Web.trip };
    var u = try t.updaterWith(o);
    defer u.deinit();
    try testing.expectError(error.Unreachable, u.check(t.a()));
}
