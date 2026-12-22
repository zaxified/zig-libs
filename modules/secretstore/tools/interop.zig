// SPDX-License-Identifier: MIT

//! LIVE oracle for `secretstore` on Linux: the Secret Service of GNOME Keyring
//! on a session bus of its own, read and written by libsecret as well.
//!
//! ⛔ Never the user's own keyring: a private `dbus-daemon` without activation,
//! a home directory made for the run, and no display, so that no window can
//! open. Nothing of the caller's environment but PATH is passed on.
//!
//! ## What it checks
//!
//!   - A bus with nobody who keeps secrets: `Unavailable`.
//!   - What `put` writes libsecret reads by the same attributes, with the label,
//!     and the other way round: text, bytes that are not text, the longest one.
//!   - `put` twice keeps one item; `delete` says whether there was one.
//!   - Two ids that differ in one attribute do not meet.
//!   - A locked keyring: `Locked` without a window, `Dismissed` when the window
//!     cannot be answered; nothing is lost by it.
//!   - The `path=` and the `abstract=` address; the bus going away.
//!
//! ## Usage
//!
//!     zig build interop-secretstore
//!
//! ## What it needs
//!
//!   - `dbus-daemon`, `gnome-keyring-daemon`, `python3` with PyGObject and the
//!     introspection data of libsecret (Debian: gir1.2-secret-1), `busctl`.
//!
//! GNOME Keyring (GPL-2.0-or-later) and libsecret (LGPL-2.1-or-later) are black
//! boxes here: not distributed with the module, their sources not read.

const std = @import("std");
const secretstore = @import("secretstore");
const Store = secretstore.Store;
const Id = secretstore.Id;

var failures: usize = 0;

fn check(ok: bool, comptime what: []const u8, args: anytype) void {
    if (ok) return;
    std.debug.print("FAIL: " ++ what ++ "\n", args);
    failures += 1;
}

fn expectErr(want: anyerror, got: anytype, comptime what: []const u8) void {
    if (got) |_| check(false, what ++ ": no error", .{}) else |e| check(e == want, what ++ ": {t}", .{e});
}

fn step(comptime name: []const u8) void {
    std.debug.print("interop-secretstore: step " ++ name ++ "\n", .{});
}

const oracle =
    \\import sys, gi
    \\gi.require_version('Secret', '1')
    \\from gi.repository import Secret
    \\S = Secret.Schema.new('x', Secret.SchemaFlags.DONT_MATCH_NAME,
    \\    {'service': Secret.SchemaAttributeType.STRING, 'account': Secret.SchemaAttributeType.STRING})
    \\what, service, account = sys.argv[1:4]
    \\a = {'service': service, 'account': account}
    \\if what == 'get':
    \\    found = Secret.Service.get_sync(Secret.ServiceFlags.NONE, None).search_sync(S, a,
    \\        Secret.SearchFlags.ALL | Secret.SearchFlags.LOAD_SECRETS, None)
    \\    for i in found:
    \\        print(i.get_label(), bytes(i.get_secret().get()).hex())
    \\else:
    \\    v = Secret.Value.new(sys.argv[4], -1, 'text/plain')
    \\    if what == 'put-session':
    \\        svc = Secret.Service.get_sync(Secret.ServiceFlags.OPEN_SESSION, None)
    \\        col = Secret.Collection.for_alias_sync(svc, 'session', Secret.CollectionFlags.NONE, None)
    \\        Secret.Item.create_sync(col, S, a, 'theirs', v, Secret.ItemCreateFlags.NONE, None)
    \\    else:
    \\        Secret.password_store_binary_sync(S, a, Secret.COLLECTION_DEFAULT, 'theirs', v, None)
;

const Ctx = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,

    fn run(x: *const Ctx, argv: []const []const u8) ![]u8 {
        const r = try std.process.run(x.gpa, x.io, .{ .argv = argv, .environ_map = x.env });
        defer x.gpa.free(r.stderr);
        errdefer x.gpa.free(r.stdout);
        if (r.term != .exited or r.term.exited != 0) {
            std.debug.print("{s}: {s}\n", .{ argv[0], r.stderr });
            return error.CommandFailed;
        }
        return r.stdout;
    }

    /// `label hex` of each item libsecret finds.
    fn asks(x: *const Ctx, id: Id) ![]u8 {
        return x.run(&.{ "/usr/bin/python3", "-I", "-c", oracle, "get", id.service, id.account });
    }

    fn reads(x: *const Ctx, id: Id, label: []const u8, secret: []const u8) !void {
        const got = try x.asks(id);
        defer x.gpa.free(got);
        const want = try x.gpa.print("{s} {x}\n", .{ label, secret });
        defer x.gpa.free(want);
        check(std.mem.eql(u8, want, got), "libsecret reads {s}, not {s}", .{ got, want });
    }

    fn holds(x: *const Ctx, store: Store, id: Id, want: ?[]const u8) !void {
        const got = store.get(x.gpa, id) catch |e| return check(false, "get: {t}", .{e});
        defer if (got) |g| secretstore.free(x.gpa, g);
        if (want) |w| {
            check(got != null and std.mem.eql(u8, got.?, w), "get returns another secret", .{});
        } else check(got == null, "get finds what is not there: {?s}", .{got});
    }
};

pub fn main(init: std.process.Init) !u8 {
    var sa: std.heap.SafeAllocator = .init(init.gpa, .{});
    const rc = checks(init, sa.allocator()) catch |e| {
        _ = sa.deinitLog(false);
        return e;
    };
    const leaks = sa.deinit();
    if (leaks != 0) {
        std.debug.print("interop-secretstore: {d} leaked allocation(s)\n", .{leaks});
        return 1;
    }
    return rc;
}

const config =
    \\<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
    \\<busconfig><type>session</type>
    \\<listen>unix:path={s}/bus</listen><listen>unix:abstract={s}/abstract</listen>
    \\<auth>EXTERNAL</auth>
    \\<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
    \\</busconfig>
;

fn checks(init: std.process.Init, gpa: std.mem.Allocator) !u8 {
    const io = init.io;
    var seed: [6]u8 = undefined;
    try io.randomSecure(&seed);
    // (a socket's path is at most 108 bytes, a build directory may be deeper)
    const dir = try gpa.print("/tmp/secretstore-{x}", .{seed});
    defer gpa.free(dir);
    var home = try std.Io.Dir.cwd().createDirPathOpen(io, dir, .{});
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    defer home.close(io);
    const text = try gpa.print(config, .{ dir, dir });
    defer gpa.free(text);
    try home.writeFile(io, .{ .sub_path = "bus.conf", .data = text });

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    const address = try gpa.print("unix:path={s}/bus", .{dir});
    defer gpa.free(address);
    try env.put("PATH", init.environ_map.get("PATH") orelse "/usr/bin:/bin");
    try env.put("HOME", dir);
    try env.put("XDG_RUNTIME_DIR", dir);
    try env.put("XDG_DATA_HOME", dir);
    try env.put("XDG_CONFIG_HOME", dir);
    try env.put("XDG_CACHE_HOME", dir);
    try env.put("DBUS_SESSION_BUS_ADDRESS", address);
    try env.put("LC_ALL", "C.UTF-8");
    const x: Ctx = .{ .gpa = gpa, .io = io, .env = &env };

    const conf = try gpa.print("--config-file={s}/bus.conf", .{dir});
    defer gpa.free(conf);
    var bus = std.process.spawn(io, .{ .argv = &.{ "dbus-daemon", conf, "--nofork", "--nopidfile", "--print-address" }, .environ_map = &env, .stdin = .ignore, .stdout = .pipe, .stderr = .inherit }) catch {
        std.debug.print("interop-secretstore: dbus-daemon is required\n", .{});
        return 2;
    };
    var bus_runs = true;
    defer if (bus_runs) bus.kill(io);
    {
        // (the address is printed when the bus listens)
        var b: [512]u8 = undefined;
        var r = bus.stdout.?.reader(io, &b);
        _ = try r.interface.takeDelimiterInclusive('\n');
    }

    const store: Store = .{ .gpa = gpa, .io = io, .bus = address };
    const id: Id = .{ .service = "Interop", .account = "novák@db.example:5432/crm" };

    step("nobody keeps secrets on the bus");
    expectErr(error.Unavailable, store.get(gpa, id), "get");
    expectErr(error.Unavailable, store.put(id, "l", "x"), "put");
    expectErr(error.Unavailable, store.delete(id), "delete");

    var ring = std.process.spawn(io, .{ .argv = &.{ "gnome-keyring-daemon", "--foreground", "--unlock", "--components=secrets", "--control-directory", dir }, .environ_map = &env, .stdin = .pipe, .stdout = .ignore, .stderr = .ignore }) catch {
        std.debug.print("interop-secretstore: gnome-keyring-daemon is required\n", .{});
        return 2;
    };
    defer ring.kill(io);
    try ring.stdin.?.writeStreamingAll(io, "keyring password");
    ring.stdin.?.close(io);
    ring.stdin = null;
    for (0..100) |_| {
        if (store.get(gpa, id)) |s| {
            check(s == null, "a new keyring has a secret", .{});
            break;
        } else |_| try io.sleep(.fromMilliseconds(50), .awake);
    } else {
        std.debug.print("interop-secretstore: the keyring did not start\n", .{});
        return 1;
    }

    step("put, read by libsecret");
    try x.holds(store, id, null);
    check(!try store.delete(id), "delete finds what is not there", .{});
    try store.put(id, "Interop: žluťoučký kůň", "heslo ěšč");
    try x.holds(store, id, "heslo ěšč");
    try x.reads(id, "Interop: žluťoučký kůň", "heslo ěšč");

    step("put again keeps one item");
    var long: [secretstore.max_secret]u8 = undefined;
    for (&long, 0..) |*b, i| b.* = @truncate(i *% 7 + 3);
    for ([_][]const u8{ "x", "\x00\xff\x01 not text", &long }) |secret| {
        try store.put(id, "again", secret);
        try x.holds(store, id, secret);
        try x.reads(id, "again", secret);
    }

    step("ids that differ in one attribute");
    const other: Id = .{ .service = "Interop", .account = "jiná" };
    const third: Id = .{ .service = "Interop 2", .account = id.account };
    try x.holds(store, other, null);
    try x.holds(store, third, null);
    try store.put(other, "other", "second");
    try x.holds(store, id, &long);
    try x.holds(store, other, "second");

    step("written by libsecret");
    {
        const said = try x.run(&.{ "/usr/bin/python3", "-I", "-c", oracle, "put", third.service, third.account, "by libsecret: č" });
        gpa.free(said);
        try x.holds(store, third, "by libsecret: č");
        try store.put(third, "ours", "ours now");
        try x.reads(third, "ours", "ours now");
    }

    step("an item of the same id in another collection");
    {
        // the session collection is a second one that needs no window; libsecret's lookup sees both
        const dup: Id = .{ .service = "Interop", .account = "in two collections" };
        const said = try x.run(&.{ "/usr/bin/python3", "-I", "-c", oracle, "put-session", dup.service, dup.account, "in session" });
        gpa.free(said);
        try x.reads(dup, "theirs", "in session");
        // only the other collection has it: not found, and nothing to delete
        try x.holds(store, dup, null);
        check(!try store.delete(dup), "delete deleted an item of another collection", .{});
        try x.reads(dup, "theirs", "in session");
        // the default one has it too: the default one answers, and delete takes only that one
        try store.put(dup, "ours", "in default");
        try x.holds(store, dup, "in default");
        check(try store.delete(dup), "delete finds the default one", .{});
        try x.holds(store, dup, null);
        try x.reads(dup, "theirs", "in session");
    }

    step("the abstract address");
    {
        const abstract = try gpa.print("unix:abstract={s}/abstract", .{dir});
        defer gpa.free(abstract);
        const s: Store = .{ .gpa = gpa, .io = io, .bus = abstract };
        try x.holds(s, other, "second");
    }

    step("a locked keyring");
    {
        const said = try x.run(&.{ "busctl", "--address", address, "call", "org.freedesktop.secrets", "/org/freedesktop/secrets", "org.freedesktop.Secret.Service", "Lock", "ao", "1", "/org/freedesktop/secrets/aliases/default" });
        defer gpa.free(said);
        var quiet = store;
        quiet.prompt = false;
        expectErr(error.Locked, quiet.get(gpa, other), "get");
        expectErr(error.Locked, quiet.put(other, "l", "lost"), "put");
        expectErr(error.Locked, quiet.delete(other), "delete");
        // (nothing on this bus can show the window: the service gives it up)
        expectErr(error.Dismissed, store.get(gpa, other), "get with a window");
        check((try quiet.get(gpa, .{ .service = "nobody", .account = "x" })) == null, "a locked keyring finds what is not there", .{});
    }

    step("the bus goes away");
    bus.kill(io);
    bus_runs = false;
    expectErr(error.Unavailable, store.get(gpa, other), "get");

    if (failures != 0) {
        std.debug.print("interop-secretstore: {d} failure(s)\n", .{failures});
        return 1;
    }
    std.debug.print("interop-secretstore: PASS\n", .{});
    return 0;
}
