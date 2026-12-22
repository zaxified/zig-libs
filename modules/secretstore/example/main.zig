// SPDX-License-Identifier: MIT

//! What a consumer of `secretstore` does when there is no secret store to talk to (a server, SSH,
//! a container, this gate): it validates what the user typed before any store is asked
//! (`BadId`, `BadSecret`), treats `Unavailable` as "hide the remember-the-password checkbox",
//! and, for tooling around the store, reads the session bus address and marshals D-Bus values
//! with the module's own `dbus` codec. Everything runs without a bus, a network or a file.
//! Checks only what the module documents.
//!
//! This is an example in the gate sense -- it is built by `zig build check-examples` against
//! the PUBLISHED module (`deps` only, no `test_deps`, no access to anything the module does
//! not export).

const std = @import("std");
const secretstore = @import("secretstore");
const dbus = secretstore.dbus;

/// A check that survives every optimize mode (the examples are RUN in the lane's mode; a
/// debug-only assert would vanish in ReleaseFast).
fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

pub fn main(init: std.process.Init) !void {
    var sa: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer if (sa.deinit() != 0) @panic("leak");
    const gpa = sa.allocator();
    const io = init.io;

    // A session bus that does not exist: a server, SSH, a container.
    const store: secretstore.Store = .{ .gpa = gpa, .io = io, .bus = "unix:path=/nonexistent-secretstore-example/bus" };
    const id: secretstore.Id = .{ .service = "Billing", .account = "novak@db.example:5432/crm" };

    // 1. No store: every call answers Unavailable, and the program asks the user instead.
    if (store.get(gpa, id)) |_| must(false, @src()) else |err| must(err == error.Unavailable, @src());
    if (store.put(id, "Billing: novak@db.example", "s3cret")) |_| must(false, @src()) else |err| must(err == error.Unavailable, @src());
    if (store.delete(id)) |_| must(false, @src()) else |err| must(err == error.Unavailable, @src());
    // an address that names no Unix socket is the same answer
    const tcp: secretstore.Store = .{ .gpa = gpa, .io = io, .bus = "tcp:host=localhost,port=1" };
    if (tcp.delete(id)) |_| must(false, @src()) else |err| must(err == error.Unavailable, @src());

    // 2. Input is checked before any store is asked, so these hold on every machine.
    const empty_service: secretstore.Id = .{ .service = "", .account = "a" };
    const nul_account: secretstore.Id = .{ .service = "s", .account = "a\x00b" };
    const long: [secretstore.max_id + 1]u8 = @splat('x');
    const too_long: secretstore.Id = .{ .service = &long, .account = "a" };
    for ([_]secretstore.Id{ empty_service, nul_account, too_long }) |bad| {
        if (store.get(gpa, bad)) |_| must(false, @src()) else |err| must(err == error.BadId, @src());
        if (store.delete(bad)) |_| must(false, @src()) else |err| must(err == error.BadId, @src());
        if (store.put(bad, "l", "p")) |_| must(false, @src()) else |err| must(err == error.BadId, @src());
    }
    const edge: secretstore.Id = .{ .service = long[0..secretstore.max_id], .account = "a" };
    if (store.get(gpa, edge)) |_| must(false, @src()) else |err| must(err == error.Unavailable, @src());

    // 3. A secret is bytes: not empty, at most max_secret.
    if (store.put(id, "l", "")) |_| must(false, @src()) else |err| must(err == error.BadSecret, @src());
    const big: [secretstore.max_secret + 1]u8 = @splat('p');
    if (store.put(id, "l", &big)) |_| must(false, @src()) else |err| must(err == error.BadSecret, @src());
    if (store.put(id, "l", big[0..secretstore.max_secret])) |_| must(false, @src()) else |err| must(err == error.Unavailable, @src());

    // 4. `free` wipes what `get` returned (here: a buffer of our own, as `get` would hand over).
    const kept = try gpa.dupe(u8, "hunter2");
    secretstore.free(gpa, kept);

    // 5. The session bus address: the first Unix socket of the list wins.
    var pb: [128]u8 = undefined;
    const path = dbus.socketPath(&pb, "tcp:host=x,port=1;unix:path=/run/user/1000/bus,guid=ab");
    must(path != null and std.mem.eql(u8, path.?, "/run/user/1000/bus"), @src());
    const abs = dbus.socketPath(&pb, "unix:abstract=/tmp/dbus-x").?;
    must(abs[0] == 0 and std.mem.eql(u8, abs[1..], "/tmp/dbus-x"), @src());
    must(dbus.socketPath(&pb, "tcp:host=x") == null, @src());

    // 6. The D-Bus wire codec: write a body, read it back, alignment and bounds checked.
    var body: dbus.Body = .{ .gpa = gpa };
    defer body.deinit();
    try body.string("org.freedesktop.Secret.Service");
    try body.int(42);
    try body.boolean(true);
    try body.signature("a{sv}");
    try body.bytes("blob");
    var cur: dbus.Cursor = .{ .data = body.out.items };
    must(std.mem.eql(u8, try cur.string(), "org.freedesktop.Secret.Service"), @src());
    must(try cur.int() == 42, @src());
    must(try cur.boolean(), @src());
    must(std.mem.eql(u8, try cur.signature(), "a{sv}"), @src());
    must(std.mem.eql(u8, try cur.bytes(), "blob"), @src());
    must(cur.done(), @src());
    if (cur.int()) |_| must(false, @src()) else |err| must(err == error.BadMessage, @src());

    // 7. A program's own tests need no session bus: `Memory` has the calls, limits and errors of
    //    the real store, keeps nothing past `deinit` and protects nothing (tests only).
    var mem: secretstore.Memory = .init(gpa);
    defer mem.deinit();
    const fake = mem.store(io);
    try fake.put(id, "Billing: novak@db.example", "s3cret");
    const back = (try fake.get(gpa, id)).?;
    defer secretstore.free(gpa, back);
    must(std.mem.eql(u8, back, "s3cret"), @src());
    must(try fake.delete(id) and !(try fake.delete(id)), @src());
    mem.fail = error.Locked; // what the program does when the user's store is locked
    if (fake.get(gpa, id)) |_| must(false, @src()) else |err| must(err == error.Locked, @src());

    std.debug.print("secretstore example: ok\n", .{});
}
