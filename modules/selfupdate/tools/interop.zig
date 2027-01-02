// SPDX-License-Identifier: MIT

//! LIVE oracle for `selfupdate` on this machine: real processes that replace
//! their own running file and start again, and the minisign program as the
//! other side of the signature.
//!
//! ## What it checks
//!
//!   - 1.0.0 checks, downloads, installs and restarts into 1.1.0 in one
//!     process id, with its arguments as they were (spaces, quotes, empty).
//!   - 1.1.0 installs 1.2.0 at its next start; 1.2.0 "crashes" at every start
//!     before it confirms: its third start runs 1.1.0 again, which is not
//!     offered 1.2.0 any more.
//!   - A second copy of the program, running all the time, is not disturbed.
//!   - `minisign -V` accepts the manifest `publish` signed; a manifest signed
//!     by `minisign -S` is accepted here.
//!   - The same in both directions for the second signature (SLH-DSA), with the
//!     program of minisign 2.x; what `publishBoth` wrote passes both programs.
//!
//! ## Usage
//!
//!     zig build interop-selfupdate
//!
//! ## What it needs
//!
//!   - `minisign` (ISC) for the signatures; a black box, not distributed.
//!   - minisign 2.x for the second one: the path in `MINISIGN2`, or `minisign2`
//!     in the search path. Without either that step is skipped and says so; a
//!     `MINISIGN2` that does not run is a failure.
//!
//! The versions are one program: this file, copied, with its version written
//! behind its end.

const std = @import("std");
const selfupdate = @import("selfupdate");
const minisign = @import("minisign");
const Io = std.Io;

const trailer = "\nselfupdate-interop-version:";
const odd_args = [_][]const u8{ "a b", "", "\"quoted\" \\", "č" };

pub fn main(init: std.process.Init) !u8 {
    const a = init.arena.allocator();
    const args = try init.minimal.args.toSlice(a);
    if (args.len > 1 and std.mem.eql(u8, args[1], "run")) return program(init.io, init.gpa, a, args[2..]);
    return drive(init.io, init.gpa, a, init.environ_map.get("MINISIGN2"));
}

// ---- the program that updates itself --------------------------------------

/// run SOURCE STATE KEY MODE LOG [odd arguments]
fn program(io: Io, gpa: std.mem.Allocator, a: std.mem.Allocator, args: []const []const u8) !u8 {
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const self = path[0..try std.process.executablePath(io, &path)];
    const whole = try Io.Dir.cwd().readFileAlloc(io, self, a, .limited(1 << 30));
    const version = whole[std.mem.findLast(u8, whole, trailer).? + trailer.len ..];
    const mode = args[3];
    const log = args[4];
    try say(io, a, log, "{s} pid={d} odd={}", .{ version, std.os.linux.getpid(), same(args[5..]) });

    var u: selfupdate.Updater = try .init(gpa, io, .{
        .app = "interop",
        .version = version,
        .source = args[0],
        .public_keys = &.{args[2]},
    }, args[1]);
    defer u.deinit();
    const again = blk: {
        const list = try a.dupe([]const u8, args);
        const out = try a.alloc([]const u8, list.len + 1);
        out[0] = "run";
        @memcpy(out[1..], list);
        break :blk out;
    };
    if (try u.begin() == .restart) {
        try say(io, a, log, "{s} restarts", .{version});
        try u.restart(again);
        return 1;
    }
    // 1.2.0 ends here at every start: it never gets to show that it works
    if (std.mem.eql(u8, version, "1.2.0")) return 7;
    if (std.mem.eql(u8, mode, "wait")) {
        // a copy that runs while its file is replaced
        try io.sleep(.fromSeconds(60), .awake);
        return 0;
    }
    u.confirm();
    const offer = try u.check(a) orelse {
        try say(io, a, log, "{s} nothing new", .{version});
        return 0;
    };
    try u.download(&offer, null);
    try say(io, a, log, "{s} has {s}", .{ version, offer.version });
    if (std.mem.eql(u8, mode, "now")) {
        try u.install();
        try u.restart(again);
        return 1;
    }
    return 0;
}

fn same(args: []const []const u8) bool {
    if (args.len != odd_args.len) return false;
    for (args, odd_args) |x, y| if (!std.mem.eql(u8, x, y)) return false;
    return true;
}

fn say(io: Io, a: std.mem.Allocator, log: []const u8, comptime f: []const u8, args: anytype) !void {
    const before = Io.Dir.cwd().readFileAlloc(io, log, a, .limited(1 << 20)) catch "";
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = log, .data = try a.print("{s}" ++ f ++ "\n", .{before} ++ args) });
}

// ---- the driver -------------------------------------------------------------

var failures: usize = 0;

fn check(ok: bool, comptime what: []const u8, args: anytype) void {
    if (ok) return;
    std.debug.print("FAIL: " ++ what ++ "\n", args);
    failures += 1;
}

fn step(comptime name: []const u8) void {
    std.debug.print("interop-selfupdate: step " ++ name ++ "\n", .{});
}

const Run = struct {
    io: Io,
    a: std.mem.Allocator,
    root: []const u8,
    key_text: []const u8,

    fn path(r: Run, name: []const u8) []const u8 {
        return r.a.print("{s}/{s}", .{ r.root, name }) catch @panic("OOM");
    }
    fn argv(r: Run, mode: []const u8, log: []const u8) ![]const []const u8 {
        const head = [_][]const u8{ r.path("app/interop"), "run", r.path("source"), r.path("state"), r.key_text, mode, r.path(log) };
        const out = try r.a.alloc([]const u8, head.len + odd_args.len);
        @memcpy(out[0..head.len], &head);
        @memcpy(out[head.len..], &odd_args);
        return out;
    }
    /// What one start of the program wrote, and how it ended.
    fn start(r: Run, mode: []const u8) !struct { []const u8, u8 } {
        Io.Dir.cwd().deleteFile(r.io, r.path("log")) catch {};
        const res = try std.process.run(r.a, r.io, .{ .argv = try r.argv(mode, "log") });
        if (res.stderr.len > 0) std.debug.print("{s}", .{res.stderr});
        return .{ try Io.Dir.cwd().readFileAlloc(r.io, r.path("log"), r.a, .limited(1 << 20)), switch (res.term) {
            .exited => |c| c,
            else => 255,
        } };
    }
    fn lines(r: Run, text: []const u8) ![]const []const u8 {
        var out: std.ArrayList([]const u8) = .empty;
        var it = std.mem.tokenizeScalar(u8, text, '\n');
        while (it.next()) |l| try out.append(r.a, l);
        return out.items;
    }
    fn tool(r: Run, args: []const []const u8) !bool {
        const res = std.process.run(r.a, r.io, .{ .argv = args }) catch |e| {
            std.debug.print("interop-selfupdate: {s}: {t}\n", .{ args[0], e });
            return false;
        };
        if (res.term != .exited or res.term.exited != 0) {
            std.debug.print("{s}{s}", .{ res.stdout, res.stderr });
            return false;
        }
        return true;
    }
};

fn drive(io: Io, gpa: std.mem.Allocator, a: std.mem.Allocator, minisign2: ?[]const u8) !u8 {
    // beside this program, in the build's cache: not a tmpfs mounted noexec
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const self = try a.dupe(u8, buf[0..try std.process.executablePath(io, &buf)]);
    var id: [8]u8 = undefined;
    try io.randomSecure(&id);
    const root = try a.print("{s}/selfupdate-{x}", .{ std.fs.path.dirname(self).?, &id });
    try Io.Dir.cwd().createDirPath(io, root);
    defer Io.Dir.cwd().deleteTree(io, root) catch {};
    var dir = try Io.Dir.cwd().openDir(io, root, .{});
    defer dir.close(io);
    for ([_][]const u8{ "app", "source", "built" }) |d| try dir.createDirPath(io, d);

    var key: minisign.KeyPair = undefined;
    minisign.KeyPair.generate(&key, io);
    var pub_file: Io.Writer.Allocating = .init(a);
    try minisign.writePublicKeyFile(&pub_file.writer, "interop", key.publicKey());
    var it = std.mem.splitScalar(u8, pub_file.written(), '\n');
    _ = it.next();
    const r: Run = .{ .io = io, .a = a, .root = root, .key_text = it.next().? };

    const bytes = try dir.readFileAlloc(io, self, a, .limited(1 << 30));
    for ([_][]const u8{ "1.0.0", "1.1.0", "1.2.0" }) |v| {
        const name = if (std.mem.eql(u8, v, "1.0.0")) "app/interop" else try a.print("built/{s}", .{v});
        try dir.writeFile(io, .{ .sub_path = name, .data = try a.print("{s}{s}{s}", .{ bytes, trailer, v }), .flags = .{ .permissions = .executable_file } });
    }
    var source = try dir.openDir(io, "source", .{});
    defer source.close(io);

    step("a second copy runs all the time");
    var copy = try std.process.spawn(io, .{ .argv = try r.argv("wait", "copy"), .stdin = .ignore, .stdout = .ignore, .stderr = .inherit });
    defer copy.kill(io);

    step("1.0.0 becomes 1.1.0 at once");
    try publish(gpa, io, &key, source, r, "1.1.0");
    {
        const text, const code = try r.start("now");
        const l = try r.lines(text);
        check(code == 0 and l.len == 4, "{d}: {s}", .{ code, text });
        if (l.len == 4) {
            check(std.mem.startsWith(u8, l[0], "1.0.0 ") and std.mem.endsWith(u8, l[0], "odd=true"), "{s}", .{l[0]});
            check(std.mem.eql(u8, l[1], "1.0.0 has 1.1.0"), "{s}", .{l[1]});
            check(std.mem.eql(u8, l[2][0..5], "1.1.0") and std.mem.eql(u8, l[2][5..], l[0][5..]), "not the same process or arguments: {s} / {s}", .{ l[0], l[2] });
            check(std.mem.eql(u8, l[3], "1.1.0 nothing new"), "{s}", .{l[3]});
        }
        check(dir.access(io, "app/interop.1.0.0.old", .{}) == error.FileNotFound, "the old file stayed", .{});
    }

    step("1.2.0 at the next start, which does not work, and back");
    try publish(gpa, io, &key, source, r, "1.2.0");
    {
        const text, _ = try r.start("later");
        check(std.mem.endsWith(u8, text, "1.1.0 has 1.2.0\n"), "{s}", .{text});
    }
    for (0..3) |i| {
        const text, const code = try r.start("later");
        const l = try r.lines(text);
        switch (i) {
            0 => check(code == 7 and l.len == 3 and std.mem.eql(u8, l[1], "1.1.0 restarts") and std.mem.startsWith(u8, l[2], "1.2.0"), "{d}: {s}", .{ code, text }),
            1 => check(code == 7 and l.len == 1 and std.mem.startsWith(u8, l[0], "1.2.0"), "{d}: {s}", .{ code, text }),
            else => check(code == 0 and l.len == 4 and std.mem.eql(u8, l[1], "1.2.0 restarts") and std.mem.startsWith(u8, l[2], "1.1.0") and std.mem.eql(u8, l[3], "1.1.0 nothing new"), "{d}: {s}", .{ code, text }),
        }
    }
    const copy_said = try dir.readFileAlloc(io, "copy", a, .limited(1 << 16));
    check((try r.lines(copy_said)).len == 1, "the copy: {s}", .{copy_said});
    check(std.os.linux.errno(std.os.linux.kill(copy.id.?, @fromBackingInt(@as(u8, 0)))) == .SUCCESS, "the copy ended", .{});

    step("minisign verifies ours");
    check(try r.tool(&.{ "minisign", "-V", "-H", "-P", r.key_text, "-m", r.path("source/manifest.json") }), "minisign refuses", .{});

    step("and signs one for us");
    check(try r.tool(&.{ "minisign", "-G", "-W", "-p", r.path("k.pub"), "-s", r.path("k.key") }), "minisign -G", .{});
    check(try r.tool(&.{ "minisign", "-S", "-W", "-s", r.path("k.key"), "-m", r.path("source/manifest.json") }), "minisign -S", .{});
    if (dir.readFileAlloc(io, "k.pub", a, .limited(4096))) |text| {
        const theirs = try minisign.parsePublicKeyFile(text);
        const m = try dir.readFileAlloc(io, "source/manifest.json", a, .limited(1 << 20));
        const s = try dir.readFileAlloc(io, "source/manifest.json.minisig", a, .limited(1 << 20));
        if (selfupdate.verify(a, &.{theirs.key}, m, s)) |x| {
            check(std.mem.eql(u8, x.version, "1.2.0"), "{s}", .{x.version});
        } else |e| check(false, "theirs: {t}", .{e});
        check(selfupdate.verify(a, &.{key.publicKey()}, m, s) == error.BadSignature, "another key was accepted", .{});
    } else |_| {}

    try second(gpa, io, a, r, dir, &key, minisign2);

    if (failures > 0) return 1;
    step("ok");
    return 0;
}

fn second(gpa: std.mem.Allocator, io: Io, a: std.mem.Allocator, r: Run, dir: Io.Dir, key: *const minisign.KeyPair, named: ?[]const u8) !void {
    const program2 = named orelse "minisign2";
    const version = std.process.run(a, io, .{ .argv = &.{ program2, "-v" } }) catch |e| {
        check(named == null, "MINISIGN2={s}: {t}", .{ program2, e });
        if (named == null) std.debug.print("interop-selfupdate: SKIP the second signature: {s}: {t} (set MINISIGN2)\n", .{ program2, e });
        return;
    };
    check(std.mem.startsWith(u8, version.stdout, "minisign 2."), "not minisign 2.x: {s}", .{version.stdout});

    step("minisign 2 verifies both of ours");
    try dir.createDirPath(io, "both");
    var both = try dir.openDir(io, "both", .{});
    defer both.close(io);
    const slh = minisign.slh;
    var ours: slh.KeyPair = undefined;
    slh.KeyPair.generate(&ours, io);
    var pub_file: Io.Writer.Allocating = .init(a);
    try minisign.writePublicKeyFile(&pub_file.writer, "interop", ours.publicKey());
    try dir.writeFile(io, .{ .sub_path = "ours2.pub", .data = pub_file.written() });
    try selfupdate.publishBoth(gpa, io, key, &ours, &.{
        .app = "interop",
        .version = "1.3.0",
        .released = Io.Clock.real.now(io).toSeconds(),
        .files = &.{.{ .target = selfupdate.native_target, .path = r.path("built/1.2.0") }},
    }, both);
    const manifest = r.path("both/manifest.json");
    check(try r.tool(&.{ program2, "-V", "-p", r.path("ours2.pub"), "-m", manifest }), "minisign 2 refuses the second signature", .{});
    check(try r.tool(&.{ program2, "-V", "-P", r.key_text, "-m", manifest }), "minisign 2 refuses the first signature", .{});
    check(try r.tool(&.{ "minisign", "-V", "-H", "-P", r.key_text, "-m", manifest }), "minisign refuses the first signature", .{});

    step("and signs one for us");
    check(try r.tool(&.{ program2, "-G", "-W", "-p", r.path("k2.pub"), "-s", r.path("k2.key") }), "minisign 2 -G", .{});
    check(try r.tool(&.{ program2, "-S", "-W", "-s", r.path("k2.key"), "-m", manifest }), "minisign 2 -S", .{});
    const theirs = try slh.parsePublicKeyFile(try dir.readFileAlloc(io, "k2.pub", a, .limited(4096)));
    const m = try both.readFileAlloc(io, selfupdate.manifest_name, a, .limited(1 << 20));
    const s1 = try both.readFileAlloc(io, selfupdate.signature_name, a, .limited(1 << 20));
    const s2 = try both.readFileAlloc(io, selfupdate.signature_pq_name, a, .limited(1 << 20));
    if (selfupdate.verifyBoth(a, &.{key.publicKey()}, &.{theirs.key}, m, s1, s2)) |x| {
        check(std.mem.eql(u8, x.version, "1.3.0"), "{s}", .{x.version});
    } else |e| check(false, "theirs: {t}", .{e});
    check(selfupdate.verifyBoth(a, &.{key.publicKey()}, &.{ours.publicKey()}, m, s1, s2) == error.BadSignature, "another second key was accepted", .{});
}

fn publish(gpa: std.mem.Allocator, io: Io, key: *const minisign.KeyPair, source: Io.Dir, r: Run, version: []const u8) !void {
    try selfupdate.publish(gpa, io, key, &.{
        .app = "interop",
        .version = version,
        .released = Io.Clock.real.now(io).toSeconds(),
        .files = &.{.{ .target = selfupdate.native_target, .path = r.path(try r.a.print("built/{s}", .{version})) }},
    }, source);
}
