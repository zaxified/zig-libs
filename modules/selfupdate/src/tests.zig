// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const minisign = @import("minisign");
const http = @import("http");
const testkit = @import("testkit");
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
    /// What the missing file is answered with.
    missing_status: u16 = 404,
    asked_second: usize = 0,

    fn trip(ctx: ?*anyopaque, c: *http.Client, req: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
        const w: *Web = @ptrCast(@alignCast(ctx.?));
        const name = std.mem.cutPrefix(u8, req.url.path, "/shop/") orelse return c.synthetic(.{ .status = 404 });
        if (std.mem.eql(u8, name, selfupdate.signature_pq_name)) w.asked_second += 1;
        if (std.mem.eql(u8, name, w.missing)) return c.synthetic(.{ .status = w.missing_status, .body = "not here" });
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

// ---- review 2026-12-21: mutation survivors ------------------------------------

fn canChmod() bool {
    return std.Io.File.Permissions.has_executable_bit and std.os.linux.geteuid() != 0;
}

fn stateText(t: *Trial) ![]const u8 {
    return t.read("state/update.json");
}

fn has(text: []const u8, needle: []const u8) bool {
    return std.mem.find(u8, text, needle) != null;
}

/// Installs 1.1.0 over 1.0.0 (what the next start finds: `pending`).
fn installed(t: *Trial) !void {
    try t.publish("1.1.0");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    try u.download(&(try u.check(t.a())).?, null);
    try u.install();
}

test "review 2026-12-21: the state file holds `pending` until the version is settled" {
    // installed: the state names the file of the version before; ready is spent
    {
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        try installed(&t);
        const s = try stateText(&t);
        try testing.expect(has(s, "\"previous\""));
        try testing.expect(!has(s, "\"sha256\""));
    }
    // the file is another version than the manifest said: pending is dropped, the version is bad
    {
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        try installed(&t);
        var u = try t.updater("1.0.0");
        defer u.deinit();
        try testing.expectEqual(.run, try u.begin());
        const s = try stateText(&t);
        try testing.expect(!has(s, "\"previous\""));
        try testing.expect(has(s, "\"1.1.0\""));
    }
    // taken back after max_starts: pending is dropped
    {
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        try installed(&t);
        for (0..3) |_| {
            var u = try t.updater("1.1.0");
            defer u.deinit();
            _ = try u.begin();
        }
        try testing.expect(!has(try stateText(&t), "\"previous\""));
    }
    // confirmed: pending is dropped
    {
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        try installed(&t);
        var u = try t.updater("1.1.0");
        defer u.deinit();
        try testing.expectEqual(.run, try u.begin());
        try testing.expect(has(try stateText(&t), "\"previous\""));
        u.confirm();
        try testing.expect(!has(try stateText(&t), "\"previous\""));
    }
}

test "review 2026-12-21: a ready file that is not installed is forgotten by begin" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    try u.download(&offer, null);
    try testing.expect(has(try stateText(&t), "\"sha256\""));
    try t.write("app/shop.new", "version 6.6.6");
    try testing.expectEqual(.run, try u.begin());
    try testing.expect(!has(try stateText(&t), "\"sha256\""));
    try testing.expect(!t.exists("app/shop.new"));
}

test "review 2026-12-21: confirm deletes only <name>.<version>.old and <name>.bad.old" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.write("app/shop1.0.0.old", "x"); // no dot after the name
    try t.write("app/shop.1.0.0", "x"); // no .old
    try t.write("app/shop.bad", "x"); // no .old
    try t.write("app/shop.2.0.0.old", "x");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    u.confirm();
    try testing.expect(t.exists("app/shop1.0.0.old"));
    try testing.expect(t.exists("app/shop.1.0.0"));
    try testing.expect(t.exists("app/shop.bad"));
    try testing.expect(!t.exists("app/shop.2.0.0.old"));
    try testing.expect(t.exists("app/shop"));
}

test "review 2026-12-21: goodName: 200 characters are the longest" {
    const long: [201]u8 = @splat('a');
    try testing.expect(selfupdate.goodName(long[0..200]));
    try testing.expect(!selfupdate.goodName(long[0..201]));
}

test "review 2026-12-21: max_size is the size that still passes" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0"); // "version 1.1.0": 13 bytes
    var o = t.options("1.0.0");
    o.max_size = 13;
    {
        var u = try t.updaterWith(o);
        defer u.deinit();
        try testing.expectEqual(@as(u64, 13), (try u.check(t.a())).?.file.size);
    }
    o.max_size = 12;
    var u = try t.updaterWith(o);
    defer u.deinit();
    try testing.expectError(error.BadManifest, u.check(t.a()));
}

test "review 2026-12-21: a manifest caught between its two files is read again after retry_ms" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    const good = try t.read("source/manifest.json.minisig");
    try t.write("source/manifest.json.minisig", "not a signature");
    const Late = struct {
        t: *Trial,
        sig: []const u8,
        fn run(l: *@This()) void {
            io.sleep(.fromMilliseconds(40), .awake) catch return;
            l.t.write("source/manifest.json.minisig", l.sig) catch {};
        }
    };
    var late: Late = .{ .t = &t, .sig = good };
    const th = try std.Thread.spawn(.{}, Late.run, .{&late});
    defer th.join();
    var o = t.options("1.0.0");
    o.retry_ms = 400;
    var u = try t.updaterWith(o);
    defer u.deinit();
    try testing.expectEqualStrings("1.1.0", (try u.check(t.a())).?.version);
}

test "review 2026-12-21: download restarts the count and a leftover .new.part" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    const junk: [100]u8 = @splat('x');
    try t.write("app/shop.new.part", &junk);
    var done: std.atomic.Value(u64) = .init(5);
    try u.download(&offer, &done);
    try testing.expectEqual(offer.file.size, done.raw);
    // exactly the new file: nothing of the leftover behind it
    try testing.expectEqualStrings("version 1.1.0", try t.read("app/shop.new"));
    try testing.expect(!t.exists("app/shop.new.part"));
    // a second call finds it there and counts all of it again
    done.store(7, .monotonic);
    try u.download(&offer, &done);
    try testing.expectEqual(offer.file.size, done.raw);
}

test "review 2026-12-21: a part that cannot become the new file is removed" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    try t.tmp.dir.createDirPath(io, "app/shop.new"); // a name that no file can take
    try testing.expectError(error.NotWritable, u.download(&offer, null));
    try testing.expect(!t.exists("app/shop.new.part"));
}

test "review 2026-12-21: a stale file of the version before is replaced by install" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    try t.write("app/shop.1.0.0.old", "leftover");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    try u.download(&(try u.check(t.a())).?, null);
    try u.install();
    try testing.expectEqualStrings("version 1.0.0", try t.read("app/shop.1.0.0.old"));
    try testing.expectEqualStrings("version 1.1.0", try t.read("app/shop"));
}

test "review 2026-12-21: install whose state cannot be kept does not touch the program" {
    // comptime-known on Windows, so the chmod below is never compiled there
    if (!std.Io.File.Permissions.has_executable_bit or !canChmod()) return error.SkipZigTest;
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    try u.download(&(try u.check(t.a())).?, null);
    var dir = try t.tmp.dir.openDir(io, "state", .{ .iterate = true });
    defer dir.close(io);
    try dir.setPermissions(io, .fromMode(0o555));
    defer dir.setPermissions(io, .fromMode(0o755)) catch {};
    try testing.expectError(error.StateNotKept, u.install());
    try testing.expectEqualStrings("version 1.0.0", try t.read("app/shop"));
}

test "review 2026-12-21: install that cannot swap gives the ready file back" {
    // comptime-known on Windows, so the chmod below is never compiled there
    if (!std.Io.File.Permissions.has_executable_bit or !canChmod()) return error.SkipZigTest;
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    var u = try t.updater("1.0.0");
    defer u.deinit();
    try u.download(&(try u.check(t.a())).?, null);
    {
        var dir = try t.tmp.dir.openDir(io, "app", .{ .iterate = true });
        defer dir.close(io);
        try dir.setPermissions(io, .fromMode(0o555));
        defer dir.setPermissions(io, .fromMode(0o755)) catch {};
        try testing.expectError(error.NotWritable, u.install());
    }
    const s = try stateText(&t);
    try testing.expect(!has(s, "\"previous\""));
    try testing.expect(has(s, "\"sha256\""));
    // and it can be installed once the directory is writable again
    try u.install();
    try testing.expectEqualStrings("version 1.1.0", try t.read("app/shop"));
}

test "review 2026-12-21: a bad version is brought back by begin only when the state can be kept" {
    // comptime-known on Windows, so the chmod below is never compiled there
    if (!std.Io.File.Permissions.has_executable_bit or !canChmod()) return error.SkipZigTest;
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try installed(&t);
    for (0..2) |_| {
        var u = try t.updater("1.1.0");
        defer u.deinit();
        try testing.expectEqual(.run, try u.begin());
    }
    var dir = try t.tmp.dir.openDir(io, "state", .{ .iterate = true });
    defer dir.close(io);
    try dir.setPermissions(io, .fromMode(0o555));
    defer dir.setPermissions(io, .fromMode(0o755)) catch {};
    var u = try t.updater("1.1.0");
    defer u.deinit();
    try testing.expectEqual(.run, try u.begin());
    try testing.expectEqualStrings("version 1.1.0", try t.read("app/shop"));
}

test "review 2026-12-21: the list of bad versions keeps the last eight" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.tmp.dir.createDirPath(io, "state");
    try t.write("state/update.json",
        \\{"bad":["0.0.1","0.0.2","0.0.3","0.0.4","0.0.5","0.0.6","0.0.7"],
        \\ "pending":{"version":"1.1.0","previous":"shop.gone.old","swapped":true,"starts":9}}
    );
    var u = try t.updater("1.1.0");
    defer u.deinit();
    try testing.expectEqual(.run, try u.begin());
    const s = try stateText(&t);
    for ([_][]const u8{ "0.0.1", "0.0.2", "0.0.3", "0.0.4", "0.0.5", "0.0.6", "0.0.7", "1.1.0" }) |v|
        try testing.expect(has(s, try t.a().print("\"{s}\"", .{v})));
    // a ninth drops the oldest
    try t.write("state/update.json",
        \\{"bad":["0.0.1","0.0.2","0.0.3","0.0.4","0.0.5","0.0.6","0.0.7","0.0.8"],
        \\ "pending":{"version":"1.1.0","previous":"shop.gone.old","swapped":true,"starts":9}}
    );
    try testing.expectEqual(.run, try u.begin());
    const s2 = try stateText(&t);
    try testing.expect(!has(s2, "\"0.0.1\""));
    try testing.expect(has(s2, "\"0.0.2\""));
    try testing.expect(has(s2, "\"0.0.8\""));
    try testing.expect(has(s2, "\"1.1.0\""));
}

test "review 2026-12-21: publish: an existing manifest that is signed but not ours to read" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    // signed by this key, a version that is none
    try t.manifest("{\"format\":1,\"app\":\"shop\",\"version\":\"1.10\",\"files\":[]}");
    try testing.expectError(error.ForeignManifest, t.publish("1.1.0"));
    // a manifest with no signature file beside it
    try t.tmp.dir.deleteFile(io, "source/manifest.json.minisig");
    try testing.expectError(error.ForeignManifest, t.publish("1.1.0"));
}

test "review 2026-12-21: publish: file names, min_version and expires reach the manifest" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    var r = try t.release("1.2.0");
    try t.write("built-win", "windows build");
    r.files = try t.a().dupe(selfupdate.Release.Built, &.{
        r.files[0],
        .{ .target = "x86_64-windows", .path = try t.a().print("{s}/built-win", .{t.root}) },
    });
    r.min_version = "1.1.0";
    try t.publishWith(&t.key, &r);
    try testing.expect(t.exists("source/shop-1.2.0-x86_64-linux"));
    try testing.expect(t.exists("source/shop-1.2.0-x86_64-windows.exe"));
    try testing.expect(!t.exists("source/shop-1.2.0-x86_64-linux.exe"));
    try testing.expect(!t.exists("source/shop-1.2.0-x86_64-windows"));
    {
        var u = try t.updater("1.0.0");
        defer u.deinit();
        try testing.expect((try u.check(t.a())).?.required);
    }
    var r2 = try t.release("1.3.0");
    r2.expires = Trial.released + 5; // the trial's clock is 10 s after the release
    try t.publishWith(&t.key, &r2);
    var u = try t.updater("1.0.0");
    defer u.deinit();
    try testing.expectError(error.Stale, u.check(t.a()));
}

test "review 2026-12-21: publish: an empty file leaves no temporary file in the directory" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const r = try t.release("1.1.0");
    try t.write("built-1.1.0", "");
    try testing.expectError(error.BadRelease, t.publishWith(&t.key, &r));
    var dir = try t.tmp.dir.openDir(io, "source", .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    try testing.expectEqual(null, try it.next(io));
}

test "review 2026-12-21: writeWhole that fails leaves no temporary file" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.tmp.dir.createDirPath(io, "w/update.json"); // a directory where the file should go
    var dir = try t.tmp.dir.openDir(io, "w", .{ .iterate = true });
    defer dir.close(io);
    if (@import("swap.zig").writeWhole(io, dir, "update.json", "{}")) |_| return error.TestUnexpectedResult else |_| {}
    var it = dir.iterate();
    var n: usize = 0;
    while (try it.next(io)) |_| n += 1;
    try testing.expectEqual(@as(usize, 1), n);
}

// ---- compressed files (zstd) ---------------------------------------------------------------------

const zstd = @import("zstd");

/// 300000 bytes of text-like data: `a.bin` and `b.bin` (150000 each) were compressed by the
/// `zstd` command 1.5.7 (`zstd -19 --check`) and joined (`cat a.zst b.zst`): two frames.
/// Recipe: `payload` below; `sha256sum` of the 300000 bytes is `cli_sha`.
const cli_frames_hex = "28b52ffda4f0490200540b0056143d1a70370f8187484b6013f9eb151d091a5085d75065e06edaf43f94360034003500acbe3b1a3e8247d94994c361026e2eb31383b4eca7b9f4f068f46c06c9d31e8c5140af863d6c00cc3ad6b099856f6218362cea4db21bef0b725f349b1fe21c0d606d48590a04b9f8083b5dd16d991e5c9137cea6ee4c4d6f71e48a6f4f837e02edbeefe80e73ac9ce6873a2b1226971f915e5eee6a38df2742b42e2d8835d33372f2b76dfa4bf591140b93db99254aea437457bcd0c18c7c050ee74f8c875a4e80bff57244f5744e28a8d9c33b529855c1b84f21128c2a28b57a985c9571dd885a6e5456b9dfd474c7ae8975969026351e3c0f48a8812b9f9455461b715b9cad35122811fc670bfeffaf5f0331da8ae6d03174856e858ed029740bdd4207a1337411ba854ea173e80a9d091da16be812ba091d42e7d015ba091d42a7d02d740b1d84ced07d09dda1d6c2db4c768050df467a1a417d1bd93e95b749e3c0447d5bf21b9d90a77f5500000002006106d82171058050537efd28b52ffda4f0490200640b0056543d1a70370f8187484b6013f9eb151d091a5085d75065e06edaf43f94360035003500949d44391ca7413fb7657a2cfb692e3d3c1a3d9b41f2b4076314d0ab610f1b00b38e356c66e19b18860d8b7a93ec9a809bcbecc420030f718e06b036a42c05825c7c849daec8edcc1225f5215c9137cea6ee4c4d6f71e48a6f03edbeefe80e73ac9ce60756df1d0d1fc10be9e5e5ae86f37d2244ebd28258333d23277fdba6bf541f49b130d5c43a4b48939aee8a173a9891afc0e1fc89f1507b5f90fba2d91c7a39a27a3a2714d4ece11d29ccaa60dca71009461f2657655c37a2961b9555ee3735ddb15d41a91501fec683e73a2b1226971f1148a8812bafb24a921c615f9cad35122811fc670bfeffaf5f0331da8ae6d03974856e858ed059e80add840ea163e812ba091da1d3d015ba113a42c7d02574133a848ea12b742374848e4257e82674081d43d72174875a0bbe8dd2df96becdba039afa366bd4b4ffdbcc9ea8286f4b7e8340c853355500000002006106d8217105801f67cdbe";
const cli_sha = "be215f7592b345b97346486c3cec4df48a29e4e6c7eaaf8141d0cbfebd3dc4e9";

fn payload(a: std.mem.Allocator, n: usize) ![]u8 {
    const text = "selfupdate zstd fixture: the quick brown fox jumps over the lazy dog; ";
    const out = try a.alloc(u8, n);
    for (out, 0..) |*b, i| b.* = @truncate(text[i % text.len] +% @as(u8, @intCast((i / 3000) % 5)));
    return out;
}

fn shaHex(a: std.mem.Allocator, data: []const u8) ![]const u8 {
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &d, .{});
    return a.print("{x}", .{&d});
}

/// A signed manifest with one file, stored under `name` in the source.
fn zstdManifest(t: *Trial, name: []const u8, size: u64, sha: []const u8, encoding: ?[]const u8, stored: ?u64) !void {
    var enc: []const u8 = "";
    if (encoding) |e| enc = try t.a().print(",\"encoding\":\"{s}\"", .{e});
    var st: []const u8 = "";
    if (stored) |n| st = try t.a().print(",\"stored_size\":{d}", .{n});
    try t.manifest(try t.a().print(
        "{{\"format\":1,\"app\":\"shop\",\"version\":\"1.1.0\",\"released\":{d},\"files\":[{{\"target\":\"x86_64-linux\",\"name\":\"{s}\",\"size\":{d},\"sha256\":\"{s}\"{s}{s}}}]}}",
        .{ Trial.released, name, size, sha, enc, st },
    ));
}

test "zstd: published compressed, downloaded, installed; the hash is the program's" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const raw = try payload(t.a(), 300_000);
    var r = try t.release("1.1.0");
    try t.write("built-1.1.0", raw);
    r.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .zstd = true }});
    r.zstd_level = 3;
    try t.publishWith(&t.key, &r);
    try testing.expect(t.exists("source/shop-1.1.0-x86_64-linux.zst"));
    try testing.expect(!t.exists("source/shop-1.1.0-x86_64-linux"));

    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    // the manifest speaks of the program (size, hash), the stored file is smaller
    try testing.expectEqual(@as(u64, raw.len), offer.file.size);
    try testing.expectEqualStrings(try shaHex(t.a(), raw), offer.file.sha256);
    try testing.expectEqualStrings("zstd", offer.file.encoding.?);
    const stored = try t.read("source/shop-1.1.0-x86_64-linux.zst");
    try testing.expectEqual(@as(u64, stored.len), offer.file.stored_size.?);
    try testing.expect(stored.len < raw.len / 10);
    // a zstd frame (magic) with its content checksum flag set (bit 2 of the frame header descriptor)
    try testing.expectEqualSlices(u8, &.{ 0x28, 0xb5, 0x2f, 0xfd }, stored[0..4]);
    try testing.expect(stored[4] & 0x04 != 0);
    var done: std.atomic.Value(u64) = .init(0);
    try u.download(&offer, &done);
    try testing.expectEqual(@as(u64, raw.len), done.load(.monotonic));
    try testing.expectEqualSlices(u8, raw, try t.read("app/shop.new"));
    try u.install();
    try testing.expectEqualSlices(u8, raw, try t.read("app/shop"));
    try testing.expectEqual(.run, try u.begin());
}

test "zstd: a release with no compression writes the manifest earlier versions wrote" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    const text = try t.read("source/manifest.json");
    try testing.expect(std.mem.find(u8, text, "encoding") == null);
    try testing.expect(std.mem.find(u8, text, "stored_size") == null);
    const sig = try t.read("source/manifest.json.minisig");
    const m = try selfupdate.verify(t.a(), &.{t.key.publicKey()}, text, sig);
    try testing.expectEqual(@as(?[]const u8, null), m.files[0].encoding);
    try testing.expectEqual(@as(?u64, null), m.files[0].stored_size);
    // and the field order is the one of the SPEC
    const target = std.mem.find(u8, text, "\"target\"").?;
    const name = std.mem.find(u8, text, "\"name\"").?;
    const size = std.mem.find(u8, text, "\"size\"").?;
    const sha = std.mem.find(u8, text, "\"sha256\"").?;
    try testing.expect(target < name and name < size and size < sha);
}

test "zstd: frames written by the zstd command (two frames, checksums)" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const raw = try payload(t.a(), 300_000);
    try testing.expectEqualStrings(cli_sha, try shaHex(t.a(), raw));
    const frames = try t.a().alloc(u8, cli_frames_hex.len / 2);
    _ = try std.fmt.hexToBytes(frames, cli_frames_hex);
    try t.write("source/shop-1.1.0-x86_64-linux.zst", frames);
    try zstdManifest(&t, "shop-1.1.0-x86_64-linux.zst", raw.len, cli_sha, "zstd", frames.len);
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    try u.download(&offer, null);
    try testing.expectEqualSlices(u8, raw, try t.read("app/shop.new"));

    // one frame short: the signed size says 300000
    try t.tmp.dir.deleteFile(io, "app/shop.new");
    const first = frames[0..391];
    try t.write("source/shop-1.1.0-x86_64-linux.zst", first);
    try zstdManifest(&t, "shop-1.1.0-x86_64-linux.zst", raw.len, cli_sha, "zstd", first.len);
    const short = (try u.check(t.a())).?;
    try testing.expectError(error.BadDownload, u.download(&short, null));
    try testing.expect(!t.exists("app/shop.new") and !t.exists("app/shop.new.part"));
}

test "zstd: manifests that are refused" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const Case = struct { size: u64, encoding: ?[]const u8, stored: ?u64, ok: bool };
    for ([_]Case{
        .{ .size = 1000, .encoding = null, .stored = null, .ok = true },
        .{ .size = 1000, .encoding = "zstd", .stored = 500, .ok = true },
        .{ .size = 1000, .encoding = "zstd", .stored = 1, .ok = true },
        .{ .size = 1000, .encoding = "zstd", .stored = 1000 + 1000 / 128 + 1024, .ok = true }, // the most a file of this size may take
        .{ .size = 1000, .encoding = "zstd", .stored = 1000 + 1000 / 128 + 1024 + 1, .ok = false },
        .{ .size = 1000, .encoding = "zstd", .stored = 0, .ok = false },
        .{ .size = 1000, .encoding = "zstd", .stored = null, .ok = false },
        .{ .size = 1000, .encoding = null, .stored = 500, .ok = false },
        .{ .size = 1000, .encoding = "gzip", .stored = 500, .ok = false },
        .{ .size = 1000, .encoding = "ZSTD", .stored = 500, .ok = false },
        .{ .size = 1000, .encoding = "", .stored = 500, .ok = false },
        .{ .size = 1000, .encoding = "gzip", .stored = null, .ok = false },
    }) |c| {
        try zstdManifest(&t, "shop-1.1.0-x86_64-linux", c.size, sha, c.encoding, c.stored);
        if (c.ok) {
            const offer = (try u.check(t.a())).?;
            try testing.expectEqual(c.stored, offer.file.stored_size);
        } else {
            try testing.expectError(error.BadManifest, u.check(t.a()));
        }
    }
    // the limit on the program still applies to the declared size, not the stored one
    var o = t.options("1.0.0");
    o.max_size = 999;
    var small = try t.updaterWith(o);
    defer small.deinit();
    try zstdManifest(&t, "shop-1.1.0-x86_64-linux", 1000, sha, "zstd", 500);
    try testing.expectError(error.BadManifest, small.check(t.a()));
}

test "zstd: a bomb stops at the declared size" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    // 16 MiB of zeros in a few bytes, under a manifest that declares 4096
    const zeros = try t.a().alloc(u8, 16 << 20);
    @memset(zeros, 0);
    const bomb = try t.a().alloc(u8, zstd.compressBound(zeros.len));
    const n = try zstd.compress(testing.allocator, bomb, zeros, .{ .level = 1, .checksum = true });
    const frame = bomb[0..n];
    try testing.expect(frame.len < 4096);
    try t.write("source/shop-1.1.0-x86_64-linux.zst", frame);
    const declared = zeros[0..4096];
    var u = try t.updater("1.0.0");
    defer u.deinit();

    try zstdManifest(&t, "shop-1.1.0-x86_64-linux.zst", declared.len, try shaHex(t.a(), declared), "zstd", frame.len);
    var offer = (try u.check(t.a())).?;
    var done: std.atomic.Value(u64) = .init(0);
    try testing.expectError(error.BadDownload, u.download(&offer, &done));
    try testing.expect(done.load(.monotonic) <= declared.len);
    try testing.expect(!t.exists("app/shop.new") and !t.exists("app/shop.new.part"));

    // one byte past the declared size is enough to refuse (the declared size itself passes)
    const exact = zeros[0 .. 4096 + 1];
    const small_frame = try t.a().alloc(u8, zstd.compressBound(exact.len));
    const m = try zstd.compress(testing.allocator, small_frame, exact, .{ .level = 1 });
    try t.write("source/shop-1.1.0-x86_64-linux.zst", small_frame[0..m]);
    try zstdManifest(&t, "shop-1.1.0-x86_64-linux.zst", 4096, try shaHex(t.a(), declared), "zstd", m);
    offer = (try u.check(t.a())).?;
    try testing.expectError(error.BadDownload, u.download(&offer, null));
    const m2 = try zstd.compress(testing.allocator, small_frame, declared, .{ .level = 1 });
    try t.write("source/shop-1.1.0-x86_64-linux.zst", small_frame[0..m2]);
    try zstdManifest(&t, "shop-1.1.0-x86_64-linux.zst", 4096, try shaHex(t.a(), declared), "zstd", m2);
    offer = (try u.check(t.a())).?;
    try u.download(&offer, null);
    try testing.expectEqualSlices(u8, declared, try t.read("app/shop.new"));
}

test "zstd: a frame that cannot be a program, a stored file that is not what was signed" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const raw = try payload(t.a(), 20_000);
    const sha = try shaHex(t.a(), raw);
    const buf = try t.a().alloc(u8, zstd.compressBound(raw.len));
    const n = try zstd.compress(testing.allocator, buf, raw, .{ .level = 3, .checksum = true });
    const good = buf[0..n];
    var u = try t.updater("1.0.0");
    defer u.deinit();

    // a frame that declares a content size of 2^40 and a window to match
    const huge = [_]u8{ 0x28, 0xb5, 0x2f, 0xfd, 0xe0, 0, 0, 0, 0, 0, 1, 0, 0, 0x01, 0, 0 };
    const flipped = try t.a().dupe(u8, good);
    flipped[n / 2] ^= 0x40;
    const cases = [_]struct { stored: []const u8, size: ?u64 = null, claim: ?u64 = null }{
        .{ .stored = &huge },
        .{ .stored = "not zstd at all, not even close" },
        .{ .stored = good[0 .. n - 1] }, // cut
        .{ .stored = good[0 .. n / 2] },
        .{ .stored = flipped }, // damaged inside: the frame's checksum, or the signed hash
        .{ .stored = good, .claim = n - 1 }, // longer than `stored_size`: cut by it
        .{ .stored = good, .claim = n + 1 }, // shorter than `stored_size`
        .{ .stored = good, .size = raw.len - 1 }, // the signed size is another one
        .{ .stored = good, .size = raw.len + 1 },
    };
    for (cases, 0..) |c, i| {
        try t.write("source/shop-1.1.0-x86_64-linux.zst", c.stored);
        try zstdManifest(&t, "shop-1.1.0-x86_64-linux.zst", c.size orelse raw.len, sha, "zstd", c.claim orelse c.stored.len);
        const offer = (try u.check(t.a())) orelse return error.TestUnexpectedResult;
        u.download(&offer, null) catch |e| {
            try testing.expectEqual(error.BadDownload, e);
            try testing.expect(!t.exists("app/shop.new") and !t.exists("app/shop.new.part"));
            continue;
        };
        std.debug.print("case {d} was installed\n", .{i});
        return error.TestUnexpectedResult;
    }
    // a stored file that is another program (the hash is of the decoded bytes)
    const other = try payload(t.a(), 20_001);
    const m = try zstd.compress(testing.allocator, buf, other, .{ .level = 3 });
    try t.write("source/shop-1.1.0-x86_64-linux.zst", buf[0..m]);
    try zstdManifest(&t, "shop-1.1.0-x86_64-linux.zst", other.len, sha, "zstd", m);
    try testing.expectError(error.BadDownload, u.download(&(try u.check(t.a())).?, null));
    // the compressed bytes are not what the hash is of: the hash of the stored file does not pass
    try zstdManifest(&t, "shop-1.1.0-x86_64-linux.zst", other.len, try shaHex(t.a(), buf[0..m]), "zstd", m);
    try testing.expectError(error.BadDownload, u.download(&(try u.check(t.a())).?, null));
    // a source that is not there is not a bad file
    try t.tmp.dir.deleteFile(io, "source/shop-1.1.0-x86_64-linux.zst");
    try testing.expectError(error.Unreachable, u.download(&(try u.check(t.a())).?, null));
}

test "zstd: over HTTPS" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const raw = try payload(t.a(), 100_000);
    var r = try t.release("1.1.0");
    try t.write("built-1.1.0", raw);
    r.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .zstd = true }});
    r.zstd_level = 1;
    try t.publishWith(&t.key, &r);
    var web: Web = .{ .t = &t };
    var o = t.options("1.0.0");
    o.source = "https://updates.example/shop";
    o.client.round_tripper = .{ .ctx = &web, .round_trip = Web.trip };
    var u = try t.updaterWith(o);
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    try u.download(&offer, null);
    try testing.expectEqualSlices(u8, raw, try t.read("app/shop.new"));
    try t.tmp.dir.deleteFile(io, "app/shop.new");
    web.instead = "version 1.1.1";
    try testing.expectError(error.BadDownload, u.download(&offer, null));
}

// ---- a release page or object storage (B2) -----------------------------------------------------

/// Answers the way a release page does: `releases/latest/download/<asset>` is a 302 to a
/// storage path of the same server, the asset itself is there.
const Hosting = struct {
    var assets: []const [2][]const u8 = &.{};
    var hits_latest: std.atomic.Value(u32) = .init(0);
    var hits_blob: std.atomic.Value(u32) = .init(0);

    fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        if (std.mem.cutPrefix(u8, req.path, "/o/r/releases/latest/download/")) |name| {
            _ = hits_latest.fetchAdd(1, .monotonic);
            var buf: [256]u8 = undefined;
            return rw.redirect(req, try std.mem.print(&buf, "/storage/blob/{s}", .{name}), 302);
        }
        if (std.mem.cutPrefix(u8, req.path, "/storage/blob/")) |name| {
            _ = hits_blob.fetchAdd(1, .monotonic);
            for (assets) |a| if (std.mem.eql(u8, a[0], name)) {
                rw.setStatus(200);
                try rw.setHeader("Content-Type", "application/octet-stream");
                return rw.interface.writeAll(a[1]);
            };
        }
        rw.setStatus(404);
    }
};

fn serveHosting(s: *http.Server) void {
    s.serve() catch {};
}

test "hosting on a release page: the redirect of releases/latest/download is followed" {
    // `http.Server` is POSIX-only (its accept loop sets socket options through `std.posix`), so the
    // test is not compiled for Windows at all: a comptime-known branch, not a runtime skip.
    if (builtin.os.tag == .windows) return error.SkipZigTest else return hostingRedirect();
}

fn hostingRedirect() !void {
    const gpa = testing.allocator;
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const raw = try payload(t.a(), 120_000);
    var r = try t.release("1.1.0");
    try t.write("built-1.1.0", raw);
    r.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .zstd = true }});
    r.zstd_level = 3;
    try t.publishWith(&t.key, &r);
    // the three files a release has to carry, as assets of one release
    Hosting.assets = try t.a().dupe([2][]const u8, &.{
        .{ "manifest.json", try t.read("source/manifest.json") },
        .{ "manifest.json.minisig", try t.read("source/manifest.json.minisig") },
        .{ "shop-1.1.0-x86_64-linux.zst", try t.read("source/shop-1.1.0-x86_64-linux.zst") },
    });
    Hosting.hits_latest.store(0, .monotonic);
    Hosting.hits_blob.store(0, .monotonic);

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const tio = threaded.io();
    var server = http.Server.init(tio, gpa, .{ .handler = Hosting.handler });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveHosting, .{&server});
    defer thread.join();
    defer server.shutdown();

    var o = t.options("1.0.0");
    o.source = try t.a().print("http://127.0.0.1:{d}/o/r/releases/latest/download", .{server.boundAddress().getPort()});
    var u: Updater = try .init(gpa, tio, o, try t.a().print("{s}/state", .{t.root}));
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    try testing.expectEqualStrings("1.1.0", offer.version);
    try testing.expectEqual(@as(u32, 2), Hosting.hits_latest.load(.monotonic)); // manifest and signature
    try testing.expectEqual(@as(u32, 2), Hosting.hits_blob.load(.monotonic));
    try u.download(&offer, null);
    try testing.expectEqual(@as(u32, 3), Hosting.hits_latest.load(.monotonic));
    try testing.expectEqual(@as(u32, 3), Hosting.hits_blob.load(.monotonic));
    try testing.expectEqualSlices(u8, raw, try t.read("app/shop.new"));
    try u.install();
    try testing.expectEqualSlices(u8, raw, try t.read("app/shop"));

    // a redirect that goes nowhere is an unreachable source, not a file
    var gone = o;
    gone.source = try t.a().print("http://127.0.0.1:{d}/o/r/releases/latest/missing", .{server.boundAddress().getPort()});
    var v: Updater = try .init(gpa, tio, gone, try t.a().print("{s}/state2", .{t.root}));
    defer v.deinit();
    try testing.expectError(error.Unreachable, v.check(t.a()));
}

test "zstd: publish: an empty file is refused and leaves no temporary file" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    var r = try t.release("1.1.0");
    try t.write("built-1.1.0", "");
    r.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .zstd = true }});
    try testing.expectError(error.BadRelease, t.publishWith(&t.key, &r));
    var dir = try t.tmp.dir.openDir(io, "source", .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    try testing.expectEqual(null, try it.next(io));
}

// ---- delta updates ---------------------------------------------------------------------------

/// `tools/delta_fixtures.py` regenerates these: `files()` there is `fixtureFiles` here, and
/// `delta_cli_patch_hex` is what `zstd -19 --patch-from=old new` wrote for them (zstd 1.5.7).
const delta_old_sha = "a2fd9f166ec86a3551978cf21c5c8622ec9cc54d56e5144a6ab91d044a0e13c6";
const delta_new_sha = "b143b75deb23a51d71745a1a7dbaf3ab240786754bd41eff76779ed7f26b2b31";
const delta_cli_patch_hex = "28b52ffd649f143d1100842121696e73657274656420666f7220746865206e65772076657273696f6e3a20312e312e30420282061a2359b62a3bca3d09243efebfff359b88e88a99e764043520d9c377d17b3d6a22a7e5dd548515b622035c344cf39a704caaf783607991f9cd8f7cc226308256198de773dc9e353b5d9ad1d60ca243aadd835351ef8e58b7ffb240424d483dc7bf2bed4481570a90c711ad08f527e412997972e355d5e79b155c41e9639f9db03a6bdd427a79179e2e36a6d21908a864f8a217cefcaec525394c2e4d2d808f38fe810753368a0b3e4618b20a8baccfe1af8cc6e6e7d0b4b7855bdef6b992427358e0ba3b054d17165e4cc9a6ae82fe5858107f4974805df4296783444d275b1677a01ec21f4c68d5d340f5762b1b099900e1e9e06e9990bb9cd373eef648d01dd07766e105aa44e3e0e4c7fae47f5f21d188d53cdb270e10de52598b5f013c1c93b8fb80e1233365f76e534fce698654acc4bf11146d6fd9d91ae93648368df50fcef54d6d7315f6b8a91d654c25b94fc9bd213df21953a3c1fc407711e458380f077aee9ded544b723f360ccf3fb92ae5d91eb07d21364974f483622c2cc6cedc71ab8ee4e9c5cb7811890b98f9cbf976ec28c97901f9e63f0ae04abd740a6f4fdcec9b5e53a59e2970e5979924160346156351ab0393996de752b3126115ed00ebf2cb2efa6515556340176aa668e5ccbb394c1d46cc6c1b4bf9d8117105931e7570a00bddac952c8cbeebb862517c02000b8ee51dff813377feb902484ae651";

fn xorshift(a: std.mem.Allocator, seed: u32, n: usize) ![]u8 {
    const out = try a.alloc(u8, n);
    var s = seed;
    for (out) |*b| {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        b.* = @truncate(s);
    }
    return out;
}

const Pair = struct { old: []u8, new: []u8 };

fn fixtureFiles(a: std.mem.Allocator) !Pair {
    const old = try xorshift(a, 1, 6000);
    const tail = try xorshift(a, 2, 500);
    const new = try std.mem.concat(a, u8, &.{ old[0..2500], "inserted for the new version: 1.1.0", old[2500..5000], tail });
    return .{ .old = old, .new = new };
}

/// `old` is the installed program; 1.1.0 is published from `new` with a patch from `old`,
/// and (unless `keep_whole`) the whole file is taken out of the source again, so that only a
/// patch can make `.new`.
fn publishDelta(t: *Trial, pair: Pair, zstd_whole: bool, keep_whole: bool, level: i32) !void {
    try t.write("app/shop", pair.old);
    try t.write("built-1.0.0", pair.old);
    var r = try t.release("1.1.0");
    try t.write("built-1.1.0", pair.new);
    const from = try t.a().dupe([]const u8, &.{try t.a().print("{s}/built-1.0.0", .{t.root})});
    r.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .zstd = zstd_whole, .from = from }});
    r.zstd_level = level;
    try t.publishWith(&t.key, &r);
    if (!keep_whole) try t.tmp.dir.deleteFile(io, if (zstd_whole) "source/shop-1.1.0-x86_64-linux.zst" else "source/shop-1.1.0-x86_64-linux");
}

/// The manifest as it is, the number `stored_size` of the one patch changed, signed again.
fn restoreSize(t: *Trial, from: u64, to: u64) !void {
    const text = try t.read("source/manifest.json");
    const needle = try t.a().print("\"stored_size\": {d}", .{from});
    try testing.expect(std.mem.find(u8, text, needle) != null);
    const changed = try std.mem.replaceOwned(u8, t.a(), text, needle, try t.a().print("\"stored_size\": {d}", .{to}));
    try t.manifest(changed);
}

fn patchPath(t: *Trial, offer: *const selfupdate.Offer) ![]const u8 {
    return t.a().print("source/{s}", .{offer.file.deltas[0].name});
}

test "delta: the fixture generator is the one the tool has" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const p = try fixtureFiles(t.a());
    try testing.expectEqualStrings(delta_old_sha, try shaHex(t.a(), p.old));
    try testing.expectEqualStrings(delta_new_sha, try shaHex(t.a(), p.new));
}

test "delta: a patch made by the zstd command (--patch-from) is applied" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const p = try fixtureFiles(t.a());
    const patch = try t.a().alloc(u8, delta_cli_patch_hex.len / 2);
    _ = try std.fmt.hexToBytes(patch, delta_cli_patch_hex);
    try t.write("app/shop", p.old);
    try t.write("source/shop-1.1.0.zstpatch", patch);
    // (the whole file is not in the source: only the patch can give the program)
    try t.manifest(try t.a().print(
        "{{\"format\":1,\"app\":\"shop\",\"version\":\"1.1.0\",\"released\":{d},\"files\":[{{\"target\":\"x86_64-linux\",\"name\":\"shop-1.1.0\",\"size\":{d},\"sha256\":\"{s}\"," ++
            "\"deltas\":[{{\"from_sha256\":\"{s}\",\"name\":\"shop-1.1.0.zstpatch\",\"stored_size\":{d}}}]}}]}}",
        .{ Trial.released, p.new.len, delta_new_sha, delta_old_sha, patch.len },
    ));
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    try testing.expectEqual(@as(usize, 1), offer.file.deltas.len);
    var done: std.atomic.Value(u64) = .init(0);
    try testing.expectEqual(selfupdate.Via.delta, try u.downloadVia(&offer, &done));
    try testing.expectEqual(@as(u64, p.new.len), done.load(.monotonic));
    try testing.expectEqualSlices(u8, p.new, try t.read("app/shop.new"));
    try u.install();
    try testing.expectEqualSlices(u8, p.new, try t.read("app/shop"));
}

test "publish: a zstd level this build leaves out is LevelUnsupported, for a file and for a patch" {
    const plain: selfupdate.Release = .{ .app = "shop", .version = "1.1.0", .released = 0, .files = &.{} };
    try testing.expectEqual(@as(i32, if (zstd.all_strategies) 19 else 3), plain.zstd_level);
    // above the last level (22) in every build, 19 in one with the fast strategies only
    for ([_]i32{ 23, if (zstd.all_strategies) 23 else 19 }) |level| {
        for ([_]bool{ true, false }) |whole| {
            var t: Trial = undefined;
            try t.init();
            defer t.deinit();
            const p = try fixtureFiles(t.a());
            try testing.expectError(error.LevelUnsupported, publishDelta(&t, p, whole, true, level));
            try testing.expectError(error.FileNotFound, t.read("source/manifest.json"));
        }
        // an empty file: nothing is compressed before the end of the frame
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        var p = try fixtureFiles(t.a());
        p.new = &.{};
        try testing.expectError(error.LevelUnsupported, publishDelta(&t, p, true, true, level));
    }
}

test "delta: publish makes the patch the zstd command makes, byte for byte, and the manifest names it" {
    if (!zstd.all_strategies) return error.SkipZigTest; // level 19
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const p = try fixtureFiles(t.a());
    try publishDelta(&t, p, false, true, 19);
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    try testing.expectEqual(@as(usize, 1), offer.file.deltas.len);
    const d = offer.file.deltas[0];
    try testing.expectEqualStrings(delta_old_sha, d.from_sha256);
    try testing.expectEqualStrings("shop-1.1.0-x86_64-linux-from-" ++ delta_old_sha[0..16] ++ ".zstpatch", d.name);
    const patch = try t.read(try patchPath(&t, &offer));
    try testing.expectEqual(d.stored_size, patch.len);
    // `zstd -19 --patch-from=old new` (the other direction: the command decodes what is made here,
    // `tools/interop.zig` runs it)
    const cli = try t.a().alloc(u8, delta_cli_patch_hex.len / 2);
    _ = try std.fmt.hexToBytes(cli, delta_cli_patch_hex);
    try testing.expectEqualSlices(u8, cli, patch);
}

test "delta: published, downloaded by the patch alone, installed" {
    for ([_]bool{ false, true }) |zstd_whole| {
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        const p = try fixtureFiles(t.a());
        try publishDelta(&t, p, zstd_whole, false, 3);
        var u = try t.updater("1.0.0");
        defer u.deinit();
        const offer = (try u.check(t.a())).?;
        try testing.expectEqual(zstd_whole, offer.file.encoding != null);
        var done: std.atomic.Value(u64) = .init(0);
        try testing.expectEqual(selfupdate.Via.delta, try u.downloadVia(&offer, &done));
        try testing.expectEqual(@as(u64, p.new.len), done.load(.monotonic));
        try testing.expectEqualSlices(u8, p.new, try t.read("app/shop.new"));
        // the file is there: nothing is fetched (the patch can go)
        try t.tmp.dir.deleteFile(io, try patchPath(&t, &offer));
        try testing.expectEqual(selfupdate.Via.already_downloaded, try u.downloadVia(&offer, &done));
        try u.install();
        try testing.expectEqualSlices(u8, p.new, try t.read("app/shop"));
        try testing.expectEqual(.run, try u.begin());
    }
}

test "delta: no patch fits the installed file: the whole file, no failure" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const p = try fixtureFiles(t.a());
    try publishDelta(&t, p, false, true, 3);
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    // the installed program is another build than the patch's base: one byte
    const other = try t.a().dupe(u8, p.old);
    other[17] ^= 1;
    try t.write("app/shop", other);
    // (the patch is damaged too: it must not be touched)
    try t.write(try patchPath(&t, &offer), "not a frame");
    try testing.expectEqual(selfupdate.Via.whole, try u.downloadVia(&offer, null));
    try testing.expectEqualSlices(u8, p.new, try t.read("app/shop.new"));
    // and a program that cannot be read as a base, over the limit
    try t.tmp.dir.deleteFile(io, "app/shop.new");
    {
        const f = try t.tmp.dir.createFile(io, "app/shop", .{ .permissions = .executable_file });
        defer f.close(io);
        try f.setLength(io, selfupdate.max_delta_file + 1);
    }
    try testing.expectEqual(selfupdate.Via.whole, try u.downloadVia(&offer, null));
    try testing.expectEqualSlices(u8, p.new, try t.read("app/shop.new"));
    // an empty one
    try t.tmp.dir.deleteFile(io, "app/shop.new");
    try t.write("app/shop", "");
    try testing.expectEqual(selfupdate.Via.whole, try u.downloadVia(&offer, null));
}

test "delta: a patch that fails is followed by the whole file" {
    const Damage = enum { flipped, truncated, missing, other_result, longer, not_a_frame, empty };
    inline for (@typeInfo(Damage).@"enum".field_names, 0..) |_, i| {
        const damage: Damage = @fromBackingInt(@intCast(i));
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        const p = try fixtureFiles(t.a());
        try publishDelta(&t, p, i % 2 == 0, true, 3);
        var u = try t.updater("1.0.0");
        defer u.deinit();
        const offer = (try u.check(t.a())).?;
        const path = try patchPath(&t, &offer);
        const patch = try t.read(path);
        switch (damage) {
            .flipped => {
                const b = try t.a().dupe(u8, patch);
                b[patch.len / 2] ^= 0x10;
                try t.write(path, b);
            },
            .truncated => try t.write(path, patch[0 .. patch.len / 2]),
            .missing => try t.tmp.dir.deleteFile(io, path),
            .other_result => {
                // a good patch, of another program of the same size: it decodes, and the hash is not the signed one
                const other = try t.a().dupe(u8, p.new);
                other[100] ^= 0xff;
                const buf = try t.a().alloc(u8, zstd.compressBound(other.len));
                const n = try zstd.compress(testing.allocator, buf, other, .{ .level = 3, .checksum = true, .dictionary = .{ .prefix = .{ .bytes = p.old } }, .advanced = .{ .window_log = 14 } });
                try t.write(path, buf[0..n]);
                try restoreSize(&t, patch.len, n);
            },
            .longer => try t.write(path, try std.mem.concat(t.a(), u8, &.{ patch, patch })), // only `stored_size` bytes are read: this one is a good patch
            .not_a_frame => try t.write(path, try t.a().alloc(u8, patch.len)),
            .empty => try t.write(path, ""),
        }
        var done: std.atomic.Value(u64) = .init(0);
        const via = try u.downloadVia(&offer, &done);
        try testing.expectEqual(if (damage == .longer) selfupdate.Via.delta else selfupdate.Via.whole_after_failed_delta, via);
        try testing.expectEqual(@as(u64, p.new.len), done.load(.monotonic)); // restarted, not summed
        try testing.expectEqualSlices(u8, p.new, try t.read("app/shop.new"));
        try testing.expect(!t.exists("app/shop.new.part"));
    }
}

test "delta: a patch and a whole file that are both wrong leave nothing" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const p = try fixtureFiles(t.a());
    try publishDelta(&t, p, false, true, 3);
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    try t.write(try patchPath(&t, &offer), "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
    try t.write("source/shop-1.1.0-x86_64-linux", "short");
    try testing.expectError(error.BadDownload, u.downloadVia(&offer, null));
    try testing.expect(!t.exists("app/shop.new") and !t.exists("app/shop.new.part"));
    // and a whole file that is gone as well: the source is not there
    try t.tmp.dir.deleteFile(io, "source/shop-1.1.0-x86_64-linux");
    try testing.expectError(error.Unreachable, u.downloadVia(&offer, null));
    try testing.expect(!t.exists("app/shop.new.part"));
}

test "delta: a bomb in a patch stops at the declared size" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const p = try fixtureFiles(t.a());
    try publishDelta(&t, p, false, true, 3);
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    const zeros = try t.a().alloc(u8, 16 << 20);
    @memset(zeros, 0);
    const buf = try t.a().alloc(u8, zstd.compressBound(zeros.len));
    const n = try zstd.compress(testing.allocator, buf, zeros, .{ .level = 1, .checksum = true, .dictionary = .{ .prefix = .{ .bytes = p.old } }, .advanced = .{ .window_log = 25 } });
    try testing.expect(n < 4096);
    const old_n = offer.file.deltas[0].stored_size;
    try t.write(try patchPath(&t, &offer), buf[0..n]);
    try restoreSize(&t, old_n, n);
    const bombed = (try u.check(t.a())).?;
    var done: std.atomic.Value(u64) = .init(0);
    try testing.expectEqual(selfupdate.Via.whole_after_failed_delta, try u.downloadVia(&bombed, &done));
    try testing.expectEqual(@as(u64, p.new.len), done.load(.monotonic));
    try testing.expectEqualSlices(u8, p.new, try t.read("app/shop.new"));
}

/// A frame of raw blocks that declares a window of `2^log` bytes and a content size.
fn rawFrame(a: std.mem.Allocator, log: u5, content: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x80, @as(u8, log - 10) << 3 });
    try out.appendSlice(a, &std.mem.toBytes(@as(u32, @intCast(content.len))));
    var rest = content;
    while (true) {
        const n = @min(rest.len, 64 * 1024);
        const last = n == rest.len;
        const block: u32 = @as(u32, @intCast(n)) << 3 | @intFromBool(last);
        try out.appendSlice(a, std.mem.toBytes(block)[0..3]);
        try out.appendSlice(a, rest[0..n]);
        if (last) break;
        rest = rest[n..];
    }
    return out.items;
}

test "delta: the window of a patch is capped at 2^27 bytes" {
    for ([_]struct { log: u5, via: selfupdate.Via }{
        .{ .log = 27, .via = .delta },
        .{ .log = 28, .via = .whole_after_failed_delta },
        .{ .log = 31, .via = .whole_after_failed_delta },
    }) |c| {
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        // a program of 200000 bytes: the frame is not decoded in one pass (the output buffer
        // is smaller), so that its window is what the decoder allocates
        var p = try fixtureFiles(t.a());
        p.new = try payload(t.a(), 200_000);
        try publishDelta(&t, p, false, true, 3);
        var u = try t.updater("1.0.0");
        defer u.deinit();
        const offer = (try u.check(t.a())).?;
        const frame = try rawFrame(t.a(), c.log, p.new);
        try t.write(try patchPath(&t, &offer), frame);
        try restoreSize(&t, offer.file.deltas[0].stored_size, frame.len);
        const changed = (try u.check(t.a())).?;
        try testing.expectEqual(c.via, try u.downloadVia(&changed, null));
        try testing.expectEqualSlices(u8, p.new, try t.read("app/shop.new"));
    }
}

test "delta: over HTTPS, a patch that is not there is followed by the whole file" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const p = try fixtureFiles(t.a());
    try publishDelta(&t, p, false, true, 3);
    var web: Web = .{ .t = &t };
    var o = t.options("1.0.0");
    o.source = "https://updates.example/shop";
    o.client.round_tripper = .{ .ctx = &web, .round_trip = Web.trip };
    var u = try t.updaterWith(o);
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    try testing.expectEqual(selfupdate.Via.delta, try u.downloadVia(&offer, null));
    try testing.expectEqualSlices(u8, p.new, try t.read("app/shop.new"));
    try t.tmp.dir.deleteFile(io, "app/shop.new");
    web.missing = offer.file.deltas[0].name;
    try testing.expectEqual(selfupdate.Via.whole_after_failed_delta, try u.downloadVia(&offer, null));
    try testing.expectEqualSlices(u8, p.new, try t.read("app/shop.new"));
}

test "delta: a manifest with patches is signed, verified, and the checks on it" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const p = try fixtureFiles(t.a());
    try publishDelta(&t, p, false, true, 3);
    const text = try t.read("source/manifest.json");
    const sig = try t.read("source/manifest.json.minisig");
    const m = try selfupdate.verify(t.a(), &.{t.key.publicKey()}, text, sig);
    try testing.expectEqual(@as(usize, 1), m.files[0].deltas.len);
    // a changed byte of the text, in the patch's hash, is not signed
    const forged = try t.a().dupe(u8, text);
    forged[std.mem.find(u8, forged, delta_old_sha).?] = 'b';
    try testing.expectError(error.BadSignature, selfupdate.verify(t.a(), &.{t.key.publicKey()}, forged, sig));

    var u = try t.updater("1.0.0");
    defer u.deinit();
    const good = "\"from_sha256\":\"" ++ delta_old_sha ++ "\",\"name\":\"shop-1.1.0.zstpatch\",\"stored_size\":100";
    const Case = struct { deltas: []const u8, ok: bool };
    const most: u64 = p.new.len + (p.new.len >> 7) + 1024; // what a frame of this size may take
    const many = try std.mem.concat(t.a(), u8, &.{ "{" ++ good ++ "},", "{" ++ good ++ "},", "{" ++ good ++ "},", "{" ++ good ++ "}," });
    const sixteen = try std.mem.concat(t.a(), u8, &.{ many, many, many, "{" ++ good ++ "},{" ++ good ++ "},{" ++ good ++ "},{" ++ good ++ "}" });
    try testing.expectEqual(@as(usize, 16), std.mem.count(u8, sixteen, "from_sha256"));
    for ([_]Case{
        .{ .deltas = "", .ok = true },
        .{ .deltas = "{" ++ good ++ "}", .ok = true },
        .{ .deltas = sixteen, .ok = true },
        .{ .deltas = try std.mem.concat(t.a(), u8, &.{ sixteen, ",{" ++ good ++ "}" }), .ok = false },
        .{ .deltas = "{\"from_sha256\":\"" ++ delta_old_sha ++ "\",\"name\":\"shop-1.1.0.zstpatch\",\"stored_size\":100,\"future\":1}", .ok = true },
        .{ .deltas = "{\"from_sha256\":\"" ++ delta_old_sha[1..] ++ "\",\"name\":\"p\",\"stored_size\":100}", .ok = false },
        .{ .deltas = "{\"from_sha256\":\"" ++ delta_old_sha[2..] ++ "\",\"name\":\"p\",\"stored_size\":100}", .ok = false }, // 31 bytes
        .{ .deltas = "{\"from_sha256\":\"" ++ delta_old_sha ++ "00\",\"name\":\"p\",\"stored_size\":100}", .ok = false }, // 33 bytes
        .{ .deltas = "{\"from_sha256\":\"" ++ "zz" ++ delta_old_sha[2..] ++ "\",\"name\":\"p\",\"stored_size\":100}", .ok = false },
        .{ .deltas = "{\"from_sha256\":\"" ++ delta_old_sha ++ "\",\"name\":\"../p\",\"stored_size\":100}", .ok = false },
        .{ .deltas = "{\"from_sha256\":\"" ++ delta_old_sha ++ "\",\"name\":\"shop-1.1.0\",\"stored_size\":100}", .ok = false }, // the whole file's own name
        .{ .deltas = "{\"from_sha256\":\"" ++ delta_old_sha ++ "\",\"name\":\"p\",\"stored_size\":0}", .ok = false },
        .{ .deltas = try t.a().print("{{\"from_sha256\":\"{s}\",\"name\":\"p\",\"stored_size\":{d}}}", .{ delta_old_sha, most }), .ok = true },
        .{ .deltas = try t.a().print("{{\"from_sha256\":\"{s}\",\"name\":\"p\",\"stored_size\":{d}}}", .{ delta_old_sha, most + 1 }), .ok = false },
        .{ .deltas = "{\"name\":\"p\",\"stored_size\":100}", .ok = false },
    }) |c| {
        const dj = if (c.deltas.len == 0) "" else try t.a().print(",\"deltas\":[{s}]", .{c.deltas});
        try t.manifest(try t.a().print(
            "{{\"format\":1,\"app\":\"shop\",\"version\":\"1.1.0\",\"released\":{d},\"files\":[{{\"target\":\"x86_64-linux\",\"name\":\"shop-1.1.0\",\"size\":{d},\"sha256\":\"{s}\"{s}}}]}}",
            .{ Trial.released, p.new.len, delta_new_sha, dj },
        ));
        if (c.ok) _ = (try u.check(t.a())).? else try testing.expectError(error.BadManifest, u.check(t.a()));
    }
}

test "delta: a release with no patches writes the manifest earlier versions wrote; unknown keys are ignored" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.publish("1.1.0");
    const text = try t.read("source/manifest.json");
    try testing.expect(std.mem.find(u8, text, "deltas") == null);
    // a program before this field is the same parser without it: `Legacy` is `File` as it was
    const Legacy = struct { target: []const u8, name: []const u8, size: u64, sha256: []const u8, encoding: ?[]const u8 = null, stored_size: ?u64 = null };
    var t2: Trial = undefined;
    try t2.init();
    defer t2.deinit();
    const p = try fixtureFiles(t2.a());
    try publishDelta(&t2, p, false, true, 3);
    const with = try t2.read("source/manifest.json");
    try testing.expect(std.mem.find(u8, with, "\"deltas\"") != null);
    const Old = struct { files: []const Legacy };
    const parsed = try std.json.parseFromSliceLeaky(Old, t2.a(), with, .{ .ignore_unknown_fields = true });
    try testing.expectEqual(@as(usize, 1), parsed.files.len);
    try testing.expectEqual(@as(u64, p.new.len), parsed.files[0].size);
}

test "delta: publish: patches that are not made" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const p = try fixtureFiles(t.a());
    try t.write("built-1.0.0", p.old);
    try t.write("built-same", p.new); // the program itself
    try t.write("built-unrelated", try xorshift(t.a(), 99, 6535)); // a patch is no smaller
    try t.write("built-empty", "");
    try t.write("built-twin", p.old); // the same base twice
    var r = try t.release("1.1.0");
    try t.write("built-1.1.0", p.new);
    const base = try t.a().print("{s}/built-", .{t.root});
    const from = try t.a().dupe([]const u8, &.{
        try t.a().print("{s}same", .{base}),
        try t.a().print("{s}unrelated", .{base}),
        try t.a().print("{s}empty", .{base}),
        try t.a().print("{s}1.0.0", .{base}),
        try t.a().print("{s}twin", .{base}),
    });
    r.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .from = from }});
    try t.publishWith(&t.key, &r);
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    try testing.expectEqual(@as(usize, 1), offer.file.deltas.len);
    try testing.expectEqualStrings(delta_old_sha, offer.file.deltas[0].from_sha256);
    var dir = try t.tmp.dir.openDir(io, "source", .{ .iterate = true });
    defer dir.close(io);
    var count: usize = 0;
    var it = dir.iterate();
    while (try it.next(io)) |e| count += @intFromBool(std.mem.endsWith(u8, e.name, ".zstpatch"));
    try testing.expectEqual(@as(usize, 1), count);

    // too many, and one that is not there
    var r2 = r;
    r2.version = "1.2.0";
    const many = try t.a().alloc([]const u8, selfupdate.max_deltas + 1);
    @memset(many, from[0]);
    r2.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .from = many }});
    try testing.expectError(error.BadRelease, t.publishWith(&t.key, &r2));
    // exactly `max_deltas` is allowed (the same base repeated: one patch)
    r2.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .from = many[0..selfupdate.max_deltas] }});
    try t.publishWith(&t.key, &r2);
    r2.version = "1.3.0";
    r2.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .from = &.{"no-such-file"} }});
    try testing.expectError(error.FileNotFound, t.publishWith(&t.key, &r2));
}

test "delta: publish: a program over the limit is published whole, no patch" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.write("built-1.0.0", "old program");
    var r = try t.release("1.1.0");
    {
        const f = try t.tmp.dir.createFile(io, "built-1.1.0", .{ .permissions = .executable_file });
        defer f.close(io);
        try f.setLength(io, selfupdate.max_delta_file + 1);
    }
    const from = try t.a().dupe([]const u8, &.{try t.a().print("{s}/built-1.0.0", .{t.root})});
    r.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .from = from }});
    try t.publishWith(&t.key, &r);
    const text = try t.read("source/manifest.json");
    try testing.expect(std.mem.find(u8, text, "deltas") == null);
}

test "delta: the zstd command applies a patch publish made (when it is installed)" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    var p = try fixtureFiles(t.a());
    p.new = try payload(t.a(), 300_000); // another program, and a patch at a level that is not the command's
    try publishDelta(&t, p, false, true, 3);
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    const argv = [_][]const u8{
        "zstd",                                                  "-q",                                                               "-d",
        try t.a().print("--patch-from={s}/app/shop", .{t.root}), try t.a().print("{s}/{s}", .{ t.root, try patchPath(&t, &offer) }), "-o",
        try t.a().print("{s}/back", .{t.root}),
    };
    const res = std.process.run(t.a(), io, .{ .argv = &argv }) catch return error.SkipZigTest;
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("{s}{s}", .{ res.stdout, res.stderr });
        return error.TestUnexpectedResult;
    }
    try testing.expectEqualSlices(u8, p.new, try t.read("back"));
}

// ---- delta updates: limits, margins, allocation failure ---------------------------------------

/// A signed manifest with one raw file and one patch, written by hand.
fn deltaManifest(t: *Trial, size: u64, sha: []const u8, from_sha: []const u8, patch: []const u8, stored: u64) !void {
    try t.manifest(try t.a().print(
        "{{\"format\":1,\"app\":\"shop\",\"version\":\"1.1.0\",\"released\":{d},\"files\":[{{\"target\":\"x86_64-linux\",\"name\":\"shop-1.1.0\",\"size\":{d},\"sha256\":\"{s}\"," ++
            "\"deltas\":[{{\"from_sha256\":\"{s}\",\"name\":\"{s}\",\"stored_size\":{d}}}]}}]}}",
        .{ Trial.released, size, sha, from_sha, patch, stored },
    ));
}

/// SHA-256 of `n` zero bytes, for the two sizes at the 64 MiB limit. Written out because
/// unoptimized SHA-256 of 64 MiB takes seconds; optimized builds compute it again. In Debug
/// the library checks both values: the patch from a file of the limit is used only if the
/// first matches the installed file, and the download of the last part (one byte over) is
/// accepted only if the second matches what arrived.
fn zerosSha(n: usize) ![]const u8 {
    const cap: usize = @intCast(selfupdate.max_delta_file);
    const hex: []const u8 = if (n == cap)
        "3b6a07d0d404fab4e23b6d34bc6696a6a312dd92821332385e5af7c01c421351"
    else if (n == cap + 1)
        "91990977345985aaf03af1358f4f989d7eaf985b58529efb72f613c588f6599a"
    else
        return error.TestUnexpectedResult;
    if (builtin.mode != .debug) {
        var h: std.crypto.hash.sha2.Sha256 = .init(.{});
        const z: [65536]u8 = @splat(0);
        var left = n;
        while (left > 0) {
            const k = @min(left, z.len);
            h.update(z[0..k]);
            left -= k;
        }
        try testing.expectEqualStrings(hex, &std.fmt.bytesToHex(h.finalResult(), .lower));
    }
    return hex;
}

fn sparseFile(t: *Trial, path: []const u8, size: u64) !void {
    const f = try t.tmp.dir.createFile(io, path, .{ .permissions = .executable_file });
    defer f.close(io);
    try f.setLength(io, size);
}

/// `new` compressed with `old` as the prefix, the window that covers both.
fn makePatch(a: std.mem.Allocator, old: []const u8, new: []const u8) ![]u8 {
    const buf = try a.alloc(u8, zstd.compressBound(new.len));
    const n = try zstd.compress(testing.allocator, buf, new, .{
        .level = 1,
        .checksum = true,
        .dictionary = .{ .prefix = .{ .bytes = old } },
        .advanced = .{ .window_log = @max(10, std.math.log2_int_ceil(u64, old.len + new.len)) },
    });
    return buf[0..n];
}

test "delta: the limit of 64 MiB is exact, on the new program and on the installed one" {
    const cap: usize = @intCast(selfupdate.max_delta_file);
    const small = "an earlier small program, of a few bytes, to patch from";
    {
        // a new program of exactly the limit is published with a patch and applied from it
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        try t.write("app/shop", small);
        try t.write("built-1.0.0", small);
        var r = try t.release("1.1.0");
        try sparseFile(&t, "built-1.1.0", cap);
        const from = try t.a().dupe([]const u8, &.{try t.a().print("{s}/built-1.0.0", .{t.root})});
        r.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .from = from }});
        r.zstd_level = 1;
        try t.publishWith(&t.key, &r);
        var u = try t.updater("1.0.0");
        defer u.deinit();
        const offer = (try u.check(t.a())).?;
        try testing.expectEqual(@as(usize, 1), offer.file.deltas.len);
        try t.tmp.dir.deleteFile(io, "source/shop-1.1.0-x86_64-linux");
        var done: std.atomic.Value(u64) = .init(0);
        try testing.expectEqual(selfupdate.Via.delta, try u.downloadVia(&offer, &done));
        try testing.expectEqual(@as(u64, cap), done.load(.monotonic));
    }
    const next = try xorshift(testing.allocator, 5, 3000);
    defer testing.allocator.free(next);
    const next_sha = try shaHex(testing.allocator, next);
    defer testing.allocator.free(next_sha);
    const zeros = try testing.allocator.alloc(u8, cap + 1);
    defer testing.allocator.free(zeros);
    @memset(zeros, 0);
    for ([_]struct { installed: usize, via: selfupdate.Via }{
        .{ .installed = cap, .via = .delta },
        .{ .installed = cap + 1, .via = .whole },
    }) |c| {
        // the installed program is zeros of this size, the patch is from exactly it
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        try sparseFile(&t, "app/shop", c.installed);
        const patch = try makePatch(t.a(), zeros[0..c.installed], next);
        try t.write("source/shop-1.1.0", next);
        try t.write("source/p.zstpatch", patch);
        try deltaManifest(&t, next.len, next_sha, try zerosSha(c.installed), "p.zstpatch", patch.len);
        var u = try t.updater("1.0.0");
        defer u.deinit();
        const offer = (try u.check(t.a())).?;
        try testing.expectEqual(c.via, try u.downloadVia(&offer, null));
        try testing.expectEqualSlices(u8, next, try t.read("app/shop.new"));
    }
    {
        // a new program one byte above the limit: the manifest may name a patch, it is not used
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        try t.write("app/shop", small);
        const patch = try makePatch(t.a(), small, zeros);
        try sparseFile(&t, "source/shop-1.1.0", cap + 1);
        try t.write("source/p.zstpatch", patch);
        try deltaManifest(&t, cap + 1, try zerosSha(cap + 1), try shaHex(t.a(), small), "p.zstpatch", patch.len);
        var u = try t.updater("1.0.0");
        defer u.deinit();
        const offer = (try u.check(t.a())).?;
        try testing.expectEqual(selfupdate.Via.whole, try u.downloadVia(&offer, null));
    }
}

/// An allocator that fails the one allocation `at` (counting from 0) and no other.
const FailOnce = struct {
    backing: std.mem.Allocator,
    at: usize,
    count: usize = 0,

    fn allocator(f: *FailOnce) std.mem.Allocator {
        return .{ .ptr = f, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const f: *FailOnce = @ptrCast(@alignCast(ctx));
        defer f.count += 1;
        if (f.count == f.at) return null;
        return f.backing.rawAlloc(len, a, ra);
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const f: *FailOnce = @ptrCast(@alignCast(ctx));
        return f.backing.rawResize(m, a, n, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const f: *FailOnce = @ptrCast(@alignCast(ctx));
        return f.backing.rawRemap(m, a, n, ra);
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const f: *FailOnce = @ptrCast(@alignCast(ctx));
        f.backing.rawFree(m, a, ra);
    }
};

test "delta: a failed allocation is an error, never a reason to fall back" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const p = try fixtureFiles(t.a());
    try publishDelta(&t, p, false, true, 3);
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    var failed: usize = 0;
    var delta_done: usize = 0;
    for (0..40) |k| {
        // each allocation of the download in turn fails alone, the others go through: a
        // fallback to the whole file would then succeed, and must not be what happens
        var once: FailOnce = .{ .backing = testing.allocator, .at = k };
        u.gpa = once.allocator();
        defer u.gpa = testing.allocator;
        if (u.downloadVia(&offer, null)) |via| {
            try testing.expectEqual(selfupdate.Via.delta, via);
            delta_done += 1;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            failed += 1;
        }
        try testing.expect(!t.exists("app/shop.new.part"));
        t.tmp.dir.deleteFile(io, "app/shop.new") catch {};
    }
    // (the sweep passes every allocation of the download, and goes on past the last one)
    try testing.expect(failed > 3 and delta_done > 0);
}

test "delta: a base far back in the window is reached" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    // the new program is the first 100000 bytes of a 3 MB one: only a window as large as old + new finds them
    const old = try xorshift(t.a(), 11, 3 << 20);
    const new = try t.a().dupe(u8, old[0..100_000]);
    new[5000] ^= 1;
    try publishDelta(&t, .{ .old = old, .new = new }, false, false, 3);
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    try testing.expectEqual(@as(usize, 1), offer.file.deltas.len);
    try testing.expect(offer.file.deltas[0].stored_size < 1000);
    try testing.expectEqual(selfupdate.Via.delta, try u.downloadVia(&offer, null));
    try testing.expectEqualSlices(u8, new, try t.read("app/shop.new"));
}

test "delta: a base that is not a hash is skipped, an empty installed file takes no patch" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const p = try fixtureFiles(t.a());
    try publishDelta(&t, p, false, true, 3);
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    var o = offer;
    o.file.deltas = &.{ .{ .from_sha256 = "not a hash", .name = "x.zstpatch", .stored_size = 1 }, offer.file.deltas[0] };
    try testing.expectEqual(selfupdate.Via.delta, try u.downloadVia(&o, null));
    try t.tmp.dir.deleteFile(io, "app/shop.new");

    // an installed file of no bytes cannot be a base, even for a patch whose base is the empty file
    const plain = try makePatch(t.a(), "", p.new);
    try t.write("source/plain.zstpatch", plain);
    o.file.deltas = &.{.{ .from_sha256 = try shaHex(t.a(), ""), .name = "plain.zstpatch", .stored_size = plain.len }};
    try t.write("app/shop", "");
    try testing.expectEqual(selfupdate.Via.whole, try u.downloadVia(&o, null));
    try testing.expectEqualSlices(u8, p.new, try t.read("app/shop.new"));
}

test "delta: publish: a tiny program, the margin against the stored file, the name of a compressed one" {
    {
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        try t.write("built-1.0.0", "twenty bytes of code");
        var r = try t.release("1.1.0");
        try t.write("built-1.1.0", "thirty bytes of newer code!!");
        const from = try t.a().dupe([]const u8, &.{try t.a().print("{s}/built-1.0.0", .{t.root})});
        r.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .from = from }});
        try t.publishWith(&t.key, &r); // (a window below 2^10 is an error of zstd; a patch of this is no gain, and skipped)
        try testing.expect(std.mem.find(u8, try t.read("source/manifest.json"), "deltas") == null);
    }
    {
        // a text that compresses by itself: a patch from an unrelated file is no smaller than the
        // compressed whole file, though far smaller than the program
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        try t.write("built-1.0.0", try xorshift(t.a(), 7, 5000));
        var r = try t.release("1.1.0");
        try t.write("built-1.1.0", try payload(t.a(), 200_000));
        const from = try t.a().dupe([]const u8, &.{try t.a().print("{s}/built-1.0.0", .{t.root})});
        r.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .from = from, .zstd = true }});
        r.zstd_level = 3;
        try t.publishWith(&t.key, &r);
        try testing.expect(std.mem.find(u8, try t.read("source/manifest.json"), "deltas") == null);
    }
    {
        // an empty earlier file is no base, even where a patch from it would pay
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        try t.write("built-empty", "");
        var r = try t.release("1.1.0");
        try t.write("built-1.1.0", try payload(t.a(), 200_000));
        const from = try t.a().dupe([]const u8, &.{try t.a().print("{s}/built-empty", .{t.root})});
        r.files = try t.a().dupe(selfupdate.Release.Built, &.{.{ .target = "x86_64-linux", .path = r.files[0].path, .from = from }});
        r.zstd_level = 3;
        try t.publishWith(&t.key, &r);
        try testing.expect(std.mem.find(u8, try t.read("source/manifest.json"), "deltas") == null);
    }
    {
        // the name of a patch of a compressed file is the file's name without `.zst`
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        const p = try fixtureFiles(t.a());
        try publishDelta(&t, p, true, true, 3);
        var u = try t.updater("1.0.0");
        defer u.deinit();
        const offer = (try u.check(t.a())).?;
        try testing.expectEqualStrings("shop-1.1.0-x86_64-linux-from-" ++ delta_old_sha[0..16] ++ ".zstpatch", offer.file.deltas[0].name);
        try testing.expectEqualStrings("shop-1.1.0-x86_64-linux.zst", offer.file.name);
    }
}

test "delta: publish makes the bytes of the zstd command also on a larger program (when it is 1.6.0)" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const version = std.process.run(t.a(), io, .{ .argv = &.{ "zstd", "-V" } }) catch return error.SkipZigTest;
    if (std.mem.find(u8, version.stdout, "v1.6.0") == null) return error.SkipZigTest; // 1.5.7 writes other long-distance matches
    var p: Pair = .{ .old = try payload(t.a(), 400_000), .new = try payload(t.a(), 400_000) };
    for (0..80) |i| p.new[i * 5000 + 11] ^= 0x55; // changed here and there
    p.new = try std.mem.concat(t.a(), u8, &.{ p.new[0..200_000], try xorshift(t.a(), 4, 3000), p.new[200_000..] });
    try publishDelta(&t, p, false, true, 3);
    var u = try t.updater("1.0.0");
    defer u.deinit();
    const offer = (try u.check(t.a())).?;
    const ours = try t.read(try patchPath(&t, &offer));
    try t.write("cli-new", p.new);
    const argv = [_][]const u8{
        "zstd",                                                  "-q",
        "-3",                                                    "-f",
        try t.a().print("--patch-from={s}/app/shop", .{t.root}), try t.a().print("{s}/cli-new", .{t.root}),
        "-o",                                                    try t.a().print("{s}/cli.patch", .{t.root}),
    };
    const res = std.process.run(t.a(), io, .{ .argv = &argv }) catch return error.SkipZigTest;
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("{s}{s}", .{ res.stdout, res.stderr });
        return error.TestUnexpectedResult;
    }
    try testing.expectEqualSlices(u8, try t.read("cli.patch"), ours);
}

test "no-panic 2026-12-22: a pre-release number that does not fit is no version" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    // `std.SemanticVersion.parse` takes it, `order` runs into `unreachable`
    const big = "2.0.0-99999999999999999999a";
    try testing.expectError(error.BadOptions, t.updater(big));
    var u = try t.updater("2.0.0-rc.1");
    defer u.deinit();
    try t.manifest("{\"app\":\"shop\",\"version\":\"" ++ big ++ "\",\"files\":[]}");
    try testing.expectError(error.BadManifest, u.check(t.a()));
    try t.manifest("{\"app\":\"shop\",\"version\":\"2.0.0\",\"min_version\":\"" ++ big ++ "\",\"files\":[]}");
    try testing.expectError(error.BadManifest, u.check(t.a()));
    // the state file is the user's to write
    try t.write("state/update.json", "{\"seen\":\"" ++ big ++ "\",\"ready\":{\"version\":\"" ++ big ++ "\",\"size\":1,\"sha256\":\"00\"}}");
    try testing.expectEqual(.run, try u.begin());
    // a number that does fit stays a version
    try t.manifest("{\"app\":\"shop\",\"version\":\"2.0.0-18446744073709551615\",\"files\":[]}");
    try testing.expectEqual(null, try u.check(t.a()));
    const r = try t.release(big);
    try testing.expectError(error.BadRelease, t.publishWith(&t.key, &r));
}

test "no-panic 2026-12-22: a program with a space in its name is brought back too" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try t.write("app/My Shop", "version 1.0.0");
    try t.publish("1.1.0");
    var o = t.options("1.0.0");
    o.program = try t.a().print("{s}/app/My Shop", .{t.root});
    {
        var u = try t.updaterWith(o);
        defer u.deinit();
        try u.download(&(try u.check(t.a())).?, null);
        try u.install();
    }
    o.version = "1.1.0";
    for (0..3) |i| {
        var u = try t.updaterWith(o);
        defer u.deinit();
        try testing.expectEqual(@as(selfupdate.Begin, if (i < 2) .run else .restart), try u.begin());
    }
    try testing.expectEqualStrings("version 1.0.0", try t.read("app/My Shop"));
}

fn repeated(a: std.mem.Allocator, c: u8, n: usize) ![]u8 {
    const out = try a.alloc(u8, n);
    @memset(out, c);
    return out;
}

test "no-panic 2026-12-22: publish refuses a file name no program would take" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    // `<app>-1.1.0-x86_64-linux`: 19 characters after the name
    var r = try t.release("1.1.0");
    r.app = try repeated(t.a(), 'a', 182);
    try testing.expectError(error.BadRelease, t.publishWith(&t.key, &r));
    try testing.expect(!t.exists("source/manifest.json"));
    r.app = try repeated(t.a(), 'a', 181);
    try t.publishWith(&t.key, &r);
}

test "no-panic 2026-12-22: publish refuses a patch name no program would take" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    // the patch: 31 characters more than the file's name
    var r = try t.release("1.1.0");
    var built = r.files[0];
    built.from = &.{built.path};
    r.files = &.{built};
    r.app = try repeated(t.a(), 'a', 151);
    try testing.expectError(error.BadRelease, t.publishWith(&t.key, &r));
    r.app = try repeated(t.a(), 'a', 150);
    try t.publishWith(&t.key, &r);
}

test "no-panic 2026-12-22: publish refuses a manifest of max_manifest bytes or more" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    var r = try t.release("1.1.0");
    r.notes = "x";
    try t.publishWith(&t.key, &r);
    const base = (try t.read("source/manifest.json")).len - 1;
    r = try t.release("1.2.0");
    r.notes = try repeated(t.a(), 'x', selfupdate.max_manifest - base);
    try testing.expectError(error.BadRelease, t.publishWith(&t.key, &r));
    r.notes = r.notes[1..];
    try t.publishWith(&t.key, &r);
    try testing.expectEqual(selfupdate.max_manifest - 1, (try t.read("source/manifest.json")).len);
    var u = try t.updater("1.0.0");
    defer u.deinit();
    try testing.expectEqualStrings("1.2.0", (try u.check(t.a())).?.version);
}

test "a swap the state did not record is found in the files" {
    const Saved = struct { bad: []const []const u8 = &.{} };
    for ([_]bool{ true, false }) |happened| {
        var t: Trial = undefined;
        try t.init();
        defer t.deinit();
        try installed(&t);
        // the store after the swap was lost
        const s = try stateText(&t);
        const lost = try std.mem.replaceOwned(u8, t.a(), s, "\"swapped\": true", "\"swapped\": false");
        try testing.expect(!std.mem.eql(u8, s, lost));
        try t.write("state/update.json", lost);
        // a crash before the swap leaves the download beside the old version
        if (!happened) try t.write("app/shop.new", "version 1.1.0");
        var u = try t.updater("1.0.0");
        defer u.deinit();
        try testing.expectEqual(.run, try u.begin());
        const after = try std.json.parseFromSliceLeaky(Saved, t.a(), try stateText(&t), .{ .ignore_unknown_fields = true });
        try testing.expectEqual(@as(usize, @intFromBool(happened)), after.bad.len);
    }
}

test "confirm: a cancellation requested before it stays pending, and the work is done" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    try installed(&t);
    var u = try t.updater("1.1.0");
    defer u.deinit();
    const Task = struct {
        fn run(up: *Updater) bool {
            up.io.sleep(.fromSeconds(30), .awake) catch up.io.recancel();
            up.confirm();
            up.io.checkCancel() catch return true;
            return false;
        }
    };
    var future = try io.concurrent(Task.run, .{&u});
    try testing.expect(future.cancel(io)); // confirm did not swallow it
    try testing.expect(!t.exists("app/shop.1.0.0.old"));
}

test "a FIFO among the source files is not opened" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    const path = try t.a().printSentinel("{s}/manifest.json", .{t.source}, 0);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(std.os.linux.mknod(path, std.os.linux.S.IFIFO | 0o600, 0)));
    var u = try t.updater("1.0.0");
    defer u.deinit();
    try testing.expectError(error.Unreachable, u.check(t.a()));
}

/// Test aid: an `Io` on which the task's cancel request arrives at one chosen
/// call (after `skip` earlier ones of the hooked kinds). A call made with
/// cancelation blocked goes through and the request stays pending.
const Arrival = struct {
    var skip: usize = 0;
    var armed: bool = false;
    var vtable: std.Io.VTable = undefined;

    fn hook() std.Io {
        vtable = std.testing.io.vtable.*;
        vtable.dirRename = dirRename;
        return .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    }

    fn arrive(userdata: ?*anyopaque) void {
        if (!armed) return;
        if (skip > 0) {
            skip -= 1;
            return;
        }
        armed = false;
        std.testing.io.vtable.recancel(userdata);
    }

    fn dirRename(userdata: ?*anyopaque, from: std.Io.Dir, old: []const u8, to: std.Io.Dir, new: []const u8) std.Io.Dir.RenameError!void {
        arrive(userdata);
        return std.testing.io.vtable.dirRename(userdata, from, old, to, new);
    }
};

/// Runs `body(args)` in a canceled task, with the request due to arrive again
/// at the `skip`th hooked call on `Arrival.hook()`; checks that it arrived and
/// was not lost.
fn cancelArrivesAt(skip: usize, comptime body: anytype, args: anytype) !void {
    const Task = struct {
        fn run(n: usize, a: @TypeOf(args)) anyerror!void {
            const tio = std.testing.io;
            while (true) tio.sleep(.fromSeconds(1), .awake) catch break;
            Arrival.skip = n;
            Arrival.armed = true;
            defer Arrival.armed = false;
            try @call(.auto, body, a);
            try std.testing.expect(!Arrival.armed);
            try std.testing.expectError(error.Canceled, tio.checkCancel());
        }
    };
    var task = try std.testing.io.concurrent(Task.run, .{ skip, args });
    try task.cancel(std.testing.io);
}

fn canceledRollback(u: *selfupdate.Updater) !void {
    try testing.expectEqual(@as(selfupdate.Begin, .restart), try u.begin());
}

test "a cancel arriving at the rollback does not lose it" {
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
    for (0..2) |_| {
        var u = try t.updater("1.1.0");
        defer u.deinit();
        try testing.expectEqual(@as(selfupdate.Begin, .run), try u.begin());
    }
    var u = try t.updater("1.1.0");
    defer u.deinit();
    u.io = Arrival.hook();
    // The second rename: the first stores the state, this one brings the file back.
    try cancelArrivesAt(1, canceledRollback, .{&u});
    try testing.expectEqualStrings("version 1.0.0", try t.read("app/shop"));
}

// ---- the second signature (SLH-DSA, minisign 2.0) ------------------------------
// Signing takes seconds in a Debug build: two tests sign, the others start from `bothRelease`.

const slh = minisign.slh;
const vectors = @import("second_vectors.zig");
const sig1 = "source/" ++ selfupdate.signature_name;
const sig2 = "source/" ++ selfupdate.signature_pq_name;

fn keyPq() !slh.KeyPair {
    var raw: minisign.ParsedSecretKey = undefined;
    try slh.parseSecretKeyFile(&raw, vectors.key_a);
    var key: slh.KeyPair = undefined;
    try slh.openSecretKey(testing.allocator, &key, &raw.key, null);
    return key;
}

fn publishBoth(t: *Trial, with: std.Io, key_pq: *const slh.KeyPair, version: []const u8) !void {
    const r = try t.release(version);
    var dir = try t.tmp.dir.openDir(io, "source", .{});
    defer dir.close(io);
    try selfupdate.publishBoth(testing.allocator, with, &t.key, key_pq, &r, dir);
}

/// Options of a program that requires both signatures.
fn optionsBoth(t: *Trial, version: []const u8, keys_pq: []const []const u8) selfupdate.Options {
    var o = t.options(version);
    o.public_keys_pq = keys_pq;
    return o;
}

/// Release 1.1.0 as `publishBoth` left it, made by the first test that asks for it.
const Shared = struct {
    var key: minisign.KeyPair = undefined;
    var files: ?[3][]const u8 = null;
    /// What the directory got, in order.
    var order: [8][]const u8 = undefined;
    var renamed: usize = 0;
    var vtable: std.Io.VTable = undefined;

    fn rename(ctx: ?*anyopaque, old_dir: std.Io.Dir, old: []const u8, new_dir: std.Io.Dir, new: []const u8) std.Io.Dir.RenameError!void {
        for ([_][]const u8{ selfupdate.signature_pq_name, selfupdate.signature_name, selfupdate.manifest_name }) |name| {
            if (std.mem.eql(u8, new, name)) {
                order[renamed] = name;
                renamed += 1;
            }
        }
        return io.vtable.dirRename(ctx, old_dir, old, new_dir, new);
    }
};

/// A trial whose source is release 1.1.0 with both signatures: by `t.key` and by `vectors.key_a`.
fn bothRelease(t: *Trial) !void {
    try t.init();
    errdefer t.deinit();
    const names = [_][]const u8{ "source/manifest.json", sig1, sig2 };
    if (Shared.files) |files| {
        t.key = Shared.key;
        t.key_text = try keyText(t.a(), &t.key);
        for (names, files) |name, text| try t.write(name, text);
        try t.write("source/shop-1.1.0-x86_64-linux", "version 1.1.0");
        return;
    }
    // the second signature is introduced where a release with one is
    try t.publish("1.0.5");
    try testing.expect(!t.exists(sig2));
    Shared.vtable = io.vtable.*;
    Shared.vtable.dirRename = Shared.rename;
    try publishBoth(t, .{ .userdata = io.userdata, .vtable = &Shared.vtable }, &try keyPq(), "1.1.0");
    Shared.key = t.key;
    var files: [3][]const u8 = undefined;
    for (names, &files) |name, *text| text.* = try std.heap.page_allocator.dupe(u8, try t.read(name)); // global-alloc-ok: shared by all tests of the process; testing.allocator would report it in the one that made it
    Shared.files = files;
}

test "second signature: a program that requires both takes only a release with both" {
    var t: Trial = undefined;
    try bothRelease(&t);
    defer t.deinit();
    var u = try t.updaterWith(optionsBoth(&t, "1.0.0", &.{vectors.pub_a}));
    defer u.deinit();
    const text = try t.read("source/manifest.json");
    const first = try t.read(sig1);
    const second = try t.read(sig2);
    try testing.expect(second.len < selfupdate.max_signature_pq);
    {
        // a program from before the second key reads the same place
        var old = try t.updater("1.0.0");
        defer old.deinit();
        try testing.expectEqualStrings("1.1.0", (try old.check(t.a())).?.version);
    }

    // signed by the first key alone: what a thief of that key can make
    try t.tmp.dir.deleteFile(io, sig2);
    try testing.expectError(error.BadSignature, u.check(t.a()));
    // each in the other's place
    try t.write(sig2, first);
    try testing.expectError(error.BadSignature, u.check(t.a()));
    try t.write(sig1, second);
    try t.write(sig2, second);
    try testing.expectError(error.BadSignature, u.check(t.a()));
    try t.tmp.dir.deleteFile(io, sig1);
    try testing.expectError(error.Unreachable, u.check(t.a()));
    try t.write(sig1, first);

    // too long to be one
    const long = try t.a().alloc(u8, selfupdate.max_signature_pq + 1);
    @memset(long, 'a');
    try t.write(sig2, long);
    try testing.expectError(error.Unreachable, u.check(t.a()));
    try t.write(sig2, second);

    // another text signed by the first key only, then one signed by the second key only
    const other = try std.mem.concat(t.a(), u8, &.{ text, "\n" });
    try t.write("source/manifest.json", other);
    try t.write(sig1, try selfupdate.signManifest(t.a(), &t.key, other, "x"));
    try testing.expectError(error.BadSignature, u.check(t.a()));
    try t.write("source/manifest.json", vectors.manifest);
    try t.write(sig1, first);
    try t.write(sig2, vectors.signature);
    try testing.expectError(error.BadSignature, u.check(t.a()));

    // all three together again
    try t.write("source/manifest.json", text);
    try t.write(sig2, second);
    const offer = (try u.check(t.a())).?;
    try testing.expectEqualStrings("1.1.0", offer.version);
    try u.download(&offer, null);
    try u.install();
    try testing.expectEqualStrings("version 1.1.0", try t.read("app/shop"));
}

test "second signature: the files are written before the manifest, the second one first" {
    var t: Trial = undefined;
    try bothRelease(&t);
    defer t.deinit();
    try testing.expectEqual(3, Shared.renamed);
    for ([_][]const u8{ "manifest.json.minisig2", "manifest.json.minisig", "manifest.json" }, Shared.order[0..3]) |want, got|
        try testing.expectEqualStrings(want, got);
}

test "second signature: one made by minisign 2.0.1; damage and foreign keys" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var key: minisign.KeyPair = undefined;
    minisign.KeyPair.generate(&key, io);
    const text = vectors.manifest;
    const second = vectors.signature;
    const first = try selfupdate.signManifest(a, &key, text, "x");
    const k1 = [_]minisign.RawPublicKey{key.publicKey()};
    const k2 = [_]minisign.RawPublicKey{try slh.parsePublicKeyBase64(vectors.pub_a)};
    const other = try slh.parsePublicKeyBase64(vectors.pub_b);
    try testing.expectEqualStrings("2.0.0", (try selfupdate.verifyBoth(a, &k1, &k2, text, first, second)).version);
    const bad = error.BadSignature;
    // no key accepts nothing, and a key of one list does not serve in the other
    try testing.expectError(bad, selfupdate.verifyBoth(a, &k1, &.{}, text, first, second));
    try testing.expectError(bad, selfupdate.verifyBoth(a, &.{}, &k2, text, first, second));
    try testing.expectError(bad, selfupdate.verifyBoth(a, &k2, &k2, text, second, second));
    try testing.expectError(bad, selfupdate.verifyBoth(a, &k1, &k1, text, first, first));
    try testing.expectError(bad, selfupdate.verifyBoth(a, &k1, &k2, text, second, first));
    // another key, and another key under the right number
    try testing.expectError(bad, selfupdate.verifyBoth(a, &k1, &.{other}, text, first, second));
    var posing = other;
    posing.key_number = k2[0].key_number;
    try testing.expectError(bad, selfupdate.verifyBoth(a, &k1, &.{posing}, text, first, second));
    // while the key is changed the list has two, in any order
    _ = try selfupdate.verifyBoth(a, &k1, &.{ other, k2[0] }, text, first, second);
    _ = try selfupdate.verifyBoth(a, &k1, &.{ k2[0], other }, text, first, second);
    // the file cut anywhere, a byte of the signature or of the trusted comment changed
    var i: usize = 0;
    while (i < second.len - 1) : (i += 1009) try testing.expectError(bad, selfupdate.verifyBoth(a, &k1, &k2, text, first, second[0..i]));
    const sig_line = std.mem.findScalar(u8, second, '\n').? + 1;
    const trusted = std.mem.find(u8, second, "trusted comment: shop 2.0.0").?;
    for ([_]usize{ sig_line + 20, sig_line + 5000, trusted + "trusted comment: ".len }) |at| {
        const changed = try a.dupe(u8, second);
        changed[at] = if (changed[at] == 'A') 'B' else 'A';
        try testing.expectError(bad, selfupdate.verifyBoth(a, &k1, &k2, text, first, changed));
    }
    // the signatures decide before the text is read
    const junk = "{}";
    try testing.expectError(bad, selfupdate.verifyBoth(a, &k1, &k2, junk, try selfupdate.signManifest(a, &key, junk, "x"), second));
}

test "second signature: options, a key of the other kind is refused at once" {
    var t: Trial = undefined;
    try t.init();
    defer t.deinit();
    for ([_][]const []const u8{ &.{t.key_text}, &.{"RWQ"}, &.{""}, &.{ vectors.pub_a, t.key_text } }) |keys|
        try testing.expectError(error.BadOptions, t.updaterWith(optionsBoth(&t, "1.0.0", keys)));
    var o = t.options("1.0.0");
    o.public_keys = &.{vectors.pub_a};
    try testing.expectError(error.BadOptions, t.updaterWith(o));
    // the second list does not stand in for the first
    o.public_keys = &.{};
    o.public_keys_pq = &.{vectors.pub_a};
    try testing.expectError(error.BadOptions, t.updaterWith(o));
}

test "second signature: the second key is changed over one release that knows both" {
    var t: Trial = undefined;
    try bothRelease(&t); // signed by the new key, `a`
    defer t.deinit();
    {
        var u = try t.updaterWith(optionsBoth(&t, "1.0.0", &.{vectors.pub_b}));
        defer u.deinit();
        try testing.expectError(error.BadSignature, u.check(t.a()));
    }
    var u = try t.updaterWith(optionsBoth(&t, "1.0.1", &.{ vectors.pub_b, vectors.pub_a }));
    defer u.deinit();
    try testing.expectEqualStrings("1.1.0", (try u.check(t.a())).?.version);
}

test "second signature: publish refuses to drop it or to replace a foreign one" {
    var t: Trial = undefined;
    try bothRelease(&t);
    defer t.deinit();
    const key = try keyPq();
    const text = try t.read("source/manifest.json");
    const first = try t.read(sig1);
    const second = try t.read(sig2);

    try testing.expectError(error.SecondKeyNeeded, t.publish("1.2.0"));
    var other = key;
    other.key_number[0] ^= 1;
    try testing.expectError(error.ForeignManifest, publishBoth(&t, io, &other, "1.2.0"));
    const own = t.key;
    minisign.KeyPair.generate(&t.key, io);
    try testing.expectError(error.ForeignManifest, publishBoth(&t, io, &key, "1.2.0"));
    t.key = own;
    try testing.expectError(error.NotNewer, publishBoth(&t, io, &key, "1.1.0"));
    // none of it touched what programs read
    try testing.expectEqualStrings(text, try t.read("source/manifest.json"));
    try testing.expectEqualStrings(first, try t.read(sig1));
    try testing.expectEqualStrings(second, try t.read(sig2));
    // the manifest gone, the second signature still says what the place is
    try t.tmp.dir.deleteFile(io, "source/manifest.json");
    try testing.expectError(error.SecondKeyNeeded, t.publish("1.2.0"));
    try t.write("source/manifest.json", text);

    // the next release, over this one
    try publishBoth(&t, io, &key, "1.2.0");
    var u = try t.updaterWith(optionsBoth(&t, "1.0.0", &.{vectors.pub_a}));
    defer u.deinit();
    try testing.expectEqualStrings("1.2.0", (try u.check(t.a())).?.version);
}

test "second signature: caught before it arrived, the release is read again after retry_ms" {
    var t: Trial = undefined;
    try bothRelease(&t);
    defer t.deinit();
    const good = try t.read(sig2);
    try t.tmp.dir.deleteFile(io, sig2);
    const Late = struct {
        t: *Trial,
        sig: []const u8,
        fn run(l: *@This()) void {
            io.sleep(.fromMilliseconds(40), .awake) catch return;
            l.t.write(sig2, l.sig) catch {};
        }
    };
    var late: Late = .{ .t = &t, .sig = good };
    var o = optionsBoth(&t, "1.0.0", &.{vectors.pub_a});
    o.retry_ms = 1000;
    var u = try t.updaterWith(o);
    defer u.deinit();
    const th = try std.Thread.spawn(.{}, Late.run, .{&late});
    defer th.join();
    try testing.expectEqualStrings("1.1.0", (try u.check(t.a())).?.version);
}

test "second signature: over HTTPS" {
    var t: Trial = undefined;
    try bothRelease(&t);
    defer t.deinit();
    var web: Web = .{ .t = &t };
    var o = optionsBoth(&t, "1.0.0", &.{vectors.pub_a});
    o.source = "https://updates.example/shop";
    o.client.round_tripper = .{ .ctx = &web, .round_trip = Web.trip };
    var u = try t.updaterWith(o);
    defer u.deinit();
    try testing.expectEqualStrings("1.1.0", (try u.check(t.a())).?.version);
    try testing.expectEqual(1, web.asked_second);
    // not there: this release is not for us; a server in trouble: ask later
    web.missing = selfupdate.signature_pq_name;
    for ([_]u16{ 404, 410, 403, 500, 503, 199 }) |status| {
        web.missing_status = status;
        try testing.expectError(if (status == 404 or status == 410) error.BadSignature else error.Unreachable, u.check(t.a()));
    }
    // the first signature decides before the second is asked for
    web = .{ .t = &t };
    const first = try t.read(sig1);
    try t.write(sig1, "no signature");
    try testing.expectError(error.BadSignature, u.check(t.a()));
    try testing.expectEqual(0, web.asked_second);
    try t.write(sig1, first);
    // and a program without a second key never asks
    o.public_keys_pq = &.{};
    var old = try t.updaterWith(o);
    defer old.deinit();
    _ = (try old.check(t.a())).?;
    try testing.expectEqual(0, web.asked_second);
}
