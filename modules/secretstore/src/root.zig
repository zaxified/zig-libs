// SPDX-License-Identifier: MIT

//! Passwords and tokens kept in the operating system's own store: the Secret
//! Service of a Linux desktop (GNOME Keyring, KWallet, KeePassXC) and the
//! Credential Manager of Windows. Nothing here falls back to a file: without
//! a store there is `error.Unavailable`, and the program asks the user.
//!
//!     const store: secretstore.Store = .{ .gpa = gpa, .io = io, .bus = env.get("DBUS_SESSION_BUS_ADDRESS") };
//!     const id: secretstore.Id = .{ .service = "Billing", .account = "novak@db.example" };
//!     try store.put(id, "Billing: novak@db.example", password);
//!     const p = try store.get(gpa, id) orelse …; // null: none is kept
//!     defer secretstore.free(gpa, p);
//!
//! For a program's own tests there is `Memory`: the same calls over a map in
//! memory, no session bus needed. It keeps nothing past the process and
//! protects nothing; never use it for a real secret.
//!
//! A locked store asks the user for its password in a window of its own, and
//! the call waits for the answer: call from a thread that may wait, or with
//! `prompt = false` (`error.Locked` then).

const std = @import("std");
const keyedhash = @import("keyedhash");
const builtin = @import("builtin");
pub const dbus = @import("dbus.zig");
const Allocator = std.mem.Allocator;

pub const meta = .{
    .doc = "Passwords and tokens in the operating system's own store, no file to fall back to: the freedesktop.org Secret Service over a D-Bus client of its own (GNOME Keyring, KWallet, KeePassXC; locked collections, prompts) and the Windows Credential Manager; put, get, delete by service and account; python-keyring and go-keyring as the model",
    .platform_note = "Linux (Secret Service), Windows (Credential Manager)",
    .targets = .{ .linux64, .linux32, .windows },
    .platform = .any,
    .role = .client,
    .concurrency = .reentrant,
    .model_after = "go-keyring (put, get, delete by service and user over the Secret Service and the Credential Manager), python-keyring",
    .deps = .{"keyedhash"},
};

/// What a secret is kept under.
pub const Id = struct {
    /// The program, or the part of it.
    service: []const u8,
    /// Whose secret it is, and where. Windows ignores case in the names it
    /// keeps them under: there, ids that differ only in case may be one.
    account: []const u8,
};

/// Windows keeps at most 2560 bytes (CRED_MAX_CREDENTIAL_BLOB_SIZE); the same
/// everywhere, so that a program behaves the same.
pub const max_secret = 2560;

/// Windows takes a user name of at most 513 characters
/// (CRED_MAX_USERNAME_LENGTH); a service and an account each at most this
/// many bytes, the same everywhere.
pub const max_id = 513;

pub const Error = Allocator.Error || error{
    /// There is no store: no session bus (a server, SSH, a container), or
    /// nobody on it who keeps secrets.
    Unavailable,
    /// The store is locked and may not ask (`Store.prompt`).
    Locked,
    /// The user closed the store's window.
    Dismissed,
    /// Longer than `max_secret`, or empty.
    BadSecret,
    /// A service or an account that is empty, longer than `max_id` bytes,
    /// or holds a NUL (Windows would cut the name there, and two ids would
    /// meet).
    BadId,
    /// The store failed in another way.
    StoreFailed,
};

// A cancel while a call talks to the store ends it as any failure of the bus
// does (`Unavailable` while connecting, else `StoreFailed`), and the request
// stays pending (`Io.recancel`): `Error` has no `Canceled`.

/// Wipes and frees what `get` returned.
// secret-api-ok: it is the wipe itself; no secret passes through its own frame.
pub fn free(gpa: Allocator, secret: []u8) void {
    std.crypto.secureZero(u8, secret);
    gpa.free(secret);
}

pub const Store = struct {
    gpa: Allocator,
    io: std.Io,
    /// Linux: `DBUS_SESSION_BUS_ADDRESS`; null: `/run/user/<uid>/bus`.
    bus: ?[]const u8 = null,
    /// A locked store may ask the user to unlock it.
    prompt: bool = true,
    /// FOR TESTS ONLY: when set, every call goes to this in-memory store
    /// and `bus`, `prompt` and `io` are not used. See `Memory`, which makes
    /// the value with `Memory.store`.
    memory: ?*Memory = null,

    /// The secret (`free` it), null when none is kept under `id`.
    pub fn get(s: Store, gpa: Allocator, id: Id) Error!?[]u8 {
        try checkId(id);
        if (s.memory) |m| return m.get(s.io, gpa, id);
        return switch (builtin.os.tag) {
            .linux => service.get(s, gpa, id),
            .windows => windows.get(s.gpa, gpa, id),
            else => error.Unavailable,
        };
    }

    /// Keeps the secret, in place of the one kept under `id`. `label`: what
    /// the user sees in the store's own window.
    // secret-api-ok: the secret stays the caller's slice; its copies are the message body (heap, wiped by `Body.deinit`),
    // the connection's buffers (wiped by `Link.close`) and Windows' own (review 2026-12-21: no stack copy on any path).
    pub fn put(s: Store, id: Id, label: []const u8, secret: []const u8) Error!void {
        if (secret.len == 0 or secret.len > max_secret) return error.BadSecret;
        try checkId(id);
        if (s.memory) |m| return m.put(s.io, id, secret);
        return switch (builtin.os.tag) {
            .linux => service.put(s, id, label, secret),
            .windows => windows.put(s.gpa, id, secret),
            else => error.Unavailable,
        };
    }

    /// False: there was none.
    pub fn delete(s: Store, id: Id) Error!bool {
        try checkId(id);
        if (s.memory) |m| return m.delete(s.io, id);
        return switch (builtin.os.tag) {
            .linux => service.delete(s, id),
            .windows => windows.delete(s.gpa, id),
            else => error.Unavailable,
        };
    }
};

/// **FOR A PROGRAM'S OWN TESTS ONLY** (go-keyring's `MockInit`, keyring-rs's
/// mock credential): a secret store that lives in this value. It has the
/// limits and the errors of the real ones (`BadId`, `BadSecret`, the same
/// `max_secret` and `max_id`), wipes what it drops, and needs no session
/// bus, so a test runs on a server or in a container.
///
/// **It keeps nothing past `deinit` and protects nothing**: no persistence,
/// no encryption, no lock; the secrets are plain bytes in this process's heap.
/// Never point production code at it.
///
///     var mem: secretstore.Memory = .init(std.testing.allocator);
///     defer mem.deinit();
///     const store = mem.store(std.testing.io);
///     try store.put(id, "label", "secret"); // `label` is ignored
///
/// `fail` makes every call answer an error, so a program can test what it
/// does without a store (`.Unavailable`, `.Locked`, `.Dismissed`).
/// Calls from several threads are safe (a mutex of `store`'s `io`).
pub const Memory = struct {
    /// Holds the keys and the secrets; `get` copies with the caller's own allocator.
    gpa: Allocator,
    mutex: std.Io.Mutex = .init,
    /// Key: service, a NUL, account (neither holds a NUL: `checkId`). Value: the secret, owned.
    map: keyedhash.StringMap([]u8) = .empty,
    /// When set, `get`, `put` and `delete` return it, after the checks of the id and the secret.
    fail: ?Error = null,

    pub fn init(gpa: Allocator) Memory {
        return .{ .gpa = gpa };
    }

    /// Wipes and frees every secret.
    pub fn deinit(m: *Memory) void {
        var it = m.map.iterator();
        while (it.next()) |e| {
            std.crypto.secureZero(u8, e.value_ptr.*);
            m.gpa.free(e.value_ptr.*);
            m.gpa.free(e.key_ptr.*);
        }
        m.map.deinit(m.gpa);
        m.* = undefined;
    }

    /// A `Store` over this value; `io` is used only for the mutex. The value
    /// must not move while the store is in use.
    pub fn store(m: *Memory, io: std.Io) Store {
        return .{ .gpa = m.gpa, .io = io, .memory = m };
    }

    /// How many secrets are kept. Takes no lock (there is no `io` to take it
    /// with): call it when no other thread is inside a call of the store.
    pub fn count(m: *Memory) usize {
        return m.map.count();
    }

    fn keyOf(a: Allocator, id: Id) Allocator.Error![]u8 {
        const k = try a.alloc(u8, id.service.len + 1 + id.account.len);
        @memcpy(k[0..id.service.len], id.service);
        k[id.service.len] = 0;
        @memcpy(k[id.service.len + 1 ..], id.account);
        return k;
    }

    fn get(m: *Memory, io: std.Io, gpa: Allocator, id: Id) Error!?[]u8 {
        m.mutex.lockUncancelable(io);
        defer m.mutex.unlock(io);
        if (m.fail) |e| return e;
        const key = try keyOf(m.gpa, id);
        defer m.gpa.free(key);
        const v = m.map.get(key) orelse return null;
        return try gpa.dupe(u8, v);
    }

    fn put(m: *Memory, io: std.Io, id: Id, secret: []const u8) Error!void {
        m.mutex.lockUncancelable(io);
        defer m.mutex.unlock(io);
        if (m.fail) |e| return e;
        const key = try keyOf(m.gpa, id);
        errdefer m.gpa.free(key);
        const copy = try m.gpa.dupe(u8, secret);
        errdefer {
            std.crypto.secureZero(u8, copy);
            m.gpa.free(copy);
        }
        const slot = try m.map.getOrPut(m.gpa, key);
        if (slot.found_existing) {
            std.crypto.secureZero(u8, slot.value_ptr.*);
            m.gpa.free(slot.value_ptr.*);
            m.gpa.free(key); // the map keeps the key it already has
        }
        slot.value_ptr.* = copy;
    }

    fn delete(m: *Memory, io: std.Io, id: Id) Error!bool {
        m.mutex.lockUncancelable(io);
        defer m.mutex.unlock(io);
        if (m.fail) |e| return e;
        const key = try keyOf(m.gpa, id);
        defer m.gpa.free(key);
        const kv = m.map.fetchRemove(key) orelse return false;
        std.crypto.secureZero(u8, kv.value);
        m.gpa.free(kv.value);
        m.gpa.free(kv.key);
        return true;
    }
};

fn checkId(id: Id) error{BadId}!void {
    for ([_][]const u8{ id.service, id.account }) |x| {
        if (x.len == 0 or x.len > max_id or std.mem.findScalar(u8, x, 0) != null) return error.BadId;
    }
}

// ---- Linux -----------------------------------------------------------------

/// Secret Service API 0.2. The secret crosses the session bus as it is
/// (algorithm `plain`): the socket is the user's own. A process of the same
/// user can watch the bus (`dbus-monitor`) and read it, as it can ask the
/// store itself or read the program's memory; the other algorithm (DH) would
/// not keep it out either (SPEC "The session is `plain`").
pub const service = struct {
    const name = "org.freedesktop.secrets";
    const root_path = "/org/freedesktop/secrets";
    const default_collection = "/org/freedesktop/secrets/aliases/default";
    const iface = "org.freedesktop.Secret.Service";

    /// The bus of the user's session, for one call.
    const Link = struct {
        stream: std.Io.net.Stream,
        rb: [4096]u8 = undefined,
        wb: [4096]u8 = undefined,
        reader: std.Io.net.Stream.Reader = undefined,
        writer: std.Io.net.Stream.Writer = undefined,

        fn open(l: *Link, s: Store) Error!dbus.Bus {
            const uid = std.os.linux.getuid();
            var pb: [std.Io.net.UnixAddress.max_len]u8 = undefined;
            const path = if (s.bus) |b|
                dbus.socketPath(&pb, b) orelse return error.Unavailable
            else
                std.mem.print(&pb, "/run/user/{d}/bus", .{uid}) catch return error.Unavailable;
            l.* = .{ .stream = if (path[0] == 0) try abstract(path) else stream: {
                const address = std.Io.net.UnixAddress.init(path) catch return error.Unavailable;
                break :stream address.connect(s.io) catch |e| {
                    if (e == error.Canceled) s.io.recancel();
                    return error.Unavailable;
                };
            } };
            errdefer l.stream.close(s.io);
            l.reader = l.stream.reader(s.io, &l.rb);
            l.writer = l.stream.writer(s.io, &l.wb);
            return dbus.Bus.open(s.gpa, &l.reader.interface, &l.writer.interface, uid) catch |e| {
                l.keepCancel(s.io);
                return switch (e) {
                    error.OutOfMemory => error.OutOfMemory,
                    else => error.Unavailable,
                };
            };
        }

        /// The bus sees the stream through `std.Io.Reader`/`Writer`, which
        /// cannot say `Canceled`; the concrete ones record it.
        fn keepCancel(l: *const Link, io: std.Io) void {
            if (l.reader.err) |e| if (e == error.Canceled) return io.recancel();
            if (l.writer.err) |e| if (e == error.Canceled) io.recancel();
        }

        /// `UnixAddress.connect` of 0.17.1 counts a NUL after the name, which
        /// for an abstract one is another name.
        fn abstract(path: []const u8) Error!std.Io.net.Stream {
            const linux = std.os.linux;
            var a: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = @splat(0) };
            if (path.len > a.path.len) return error.Unavailable;
            @memcpy(a.path[0..path.len], path);
            const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
            if (linux.errno(rc) != .SUCCESS) return error.Unavailable;
            const fd: linux.fd_t = @intCast(rc);
            const len: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len);
            while (true) switch (linux.errno(linux.connect(fd, &a, len))) {
                .SUCCESS => return .{ .socket = .{ .handle = fd, .address = .{ .ip4 = .loopback(0) } } },
                .INTR => continue,
                else => {
                    _ = linux.close(fd);
                    return error.Unavailable;
                },
            };
        }

        fn close(l: *Link, s: Store) void {
            std.crypto.secureZero(u8, &l.rb);
            std.crypto.secureZero(u8, &l.wb);
            l.stream.close(s.io);
        }
    };

    fn get(s: Store, gpa: Allocator, id: Id) Error!?[]u8 {
        var link: Link = undefined;
        var bus = try link.open(s);
        defer link.close(s);
        return getFrom(&bus, s.prompt, gpa, id) catch |e| {
            link.keepCancel(s.io);
            return plain(&bus, e);
        };
    }

    fn put(s: Store, id: Id, label: []const u8, secret: []const u8) Error!void {
        var link: Link = undefined;
        var bus = try link.open(s);
        defer link.close(s);
        return putInto(&bus, s.prompt, id, label, secret) catch |e| {
            link.keepCancel(s.io);
            return plain(&bus, e);
        };
    }

    fn delete(s: Store, id: Id) Error!bool {
        var link: Link = undefined;
        var bus = try link.open(s);
        defer link.close(s);
        return deleteFrom(&bus, s.prompt, id) catch |e| {
            link.keepCancel(s.io);
            return plain(&bus, e);
        };
    }

    const Failure = dbus.Error || error{ Locked, Dismissed };

    fn plain(bus: *const dbus.Bus, e: Failure) Error {
        return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.Locked => error.Locked,
            error.Dismissed => error.Dismissed,
            error.Refused => for ([_][]const u8{ "ServiceUnknown", "NameHasNoOwner", "Spawn.ServiceNotFound", "Spawn.ExecFailed", "Spawn.ChildExited" }) |x| {
                const why = std.mem.cutPrefix(u8, bus.refusal(), "org.freedesktop.DBus.Error.") orelse break error.StoreFailed;
                if (std.mem.eql(u8, why, x)) break error.Unavailable;
            } else error.StoreFailed,
            error.BusFailed, error.BadMessage, error.MessageTooLarge => error.StoreFailed,
        };
    }

    // (over any bus: the tests have one of their own)

    pub fn getFrom(bus: *dbus.Bus, prompt: bool, gpa: Allocator, id: Id) Failure!?[]u8 {
        var session = try openSession(bus);
        defer session.deinit(bus.gpa);
        const item = (try findItem(bus, prompt, id)) orelse return null;
        defer bus.gpa.free(item);
        var body: dbus.Body = .{ .gpa = bus.gpa };
        defer body.deinit();
        try body.string(session.path);
        var m = try bus.call(.{ .destination = name, .path = item, .interface = "org.freedesktop.Secret.Item", .member = "GetSecret", .signature = "o", .body = body.out.items });
        defer m.deinit(bus.gpa);
        // (oayays): the session, parameters of the algorithm, the secret, its type
        const c = &m.body;
        try c.pad(8);
        _ = try c.string();
        _ = try c.bytes();
        return try gpa.dupe(u8, try c.bytes());
    }

    // secret-api-ok: the secret goes only into the message body on the heap (wiped by `Body.deinit` on every path) and
    // the bus's write buffer (wiped by `Link.close`); no local holds it (review 2026-12-21).
    pub fn putInto(bus: *dbus.Bus, prompt: bool, id: Id, label: []const u8, secret: []const u8) Failure!void {
        // More than a message holds, and past 4 GiB more than its length field.
        if (label.len > dbus.max_message) return error.MessageTooLarge;
        var session = try openSession(bus);
        defer session.deinit(bus.gpa);
        try unlock(bus, prompt, default_collection);
        var body: dbus.Body = .{ .gpa = bus.gpa };
        defer body.deinit();
        try body.reserve(512 + label.len + id.service.len + id.account.len + session.path.len + secret.len);
        const props = try body.begin(8);
        try body.pad(8);
        try body.string("org.freedesktop.Secret.Item.Label");
        try body.signature("s");
        try body.string(label);
        try body.pad(8);
        try body.string("org.freedesktop.Secret.Item.Attributes");
        try body.signature("a{ss}");
        try attributes(&body, id);
        body.end(props);
        try body.pad(8);
        try body.string(session.path);
        try body.bytes("");
        try body.bytes(secret);
        try body.string("text/plain; charset=utf8");
        try body.boolean(true); // in place of the one with these attributes
        var m = try bus.call(.{ .destination = name, .path = default_collection, .interface = "org.freedesktop.Secret.Collection", .member = "CreateItem", .signature = "a{sv}(oayays)b", .body = body.out.items });
        defer m.deinit(bus.gpa);
        _ = try m.body.string();
        try answerPrompt(bus, prompt, try m.body.string());
    }

    pub fn deleteFrom(bus: *dbus.Bus, prompt: bool, id: Id) Failure!bool {
        const item = (try findItem(bus, prompt, id)) orelse return false;
        defer bus.gpa.free(item);
        var m = try bus.call(.{ .destination = name, .path = item, .interface = "org.freedesktop.Secret.Item", .member = "Delete" });
        defer m.deinit(bus.gpa);
        try answerPrompt(bus, prompt, try m.body.string());
        return true;
    }

    const Session = struct {
        path: []const u8,

        fn deinit(x: *Session, gpa: Allocator) void {
            gpa.free(x.path);
        }
    };

    fn openSession(bus: *dbus.Bus) Failure!Session {
        var body: dbus.Body = .{ .gpa = bus.gpa };
        defer body.deinit();
        try body.string("plain");
        try body.signature("s");
        try body.string("");
        var m = try bus.call(.{ .destination = name, .path = root_path, .interface = iface, .member = "OpenSession", .signature = "sv", .body = body.out.items });
        defer m.deinit(bus.gpa);
        // (v, o): what the algorithm answers, an empty string here
        if (!std.mem.eql(u8, try m.body.signature(), "s")) return error.BadMessage;
        _ = try m.body.string();
        return .{ .path = try bus.gpa.dupe(u8, try m.body.string()) };
    }

    fn attributes(body: *dbus.Body, id: Id) Allocator.Error!void {
        const list = try body.begin(8);
        for ([_][2][]const u8{ .{ "service", id.service }, .{ "account", id.account } }) |kv| {
            try body.pad(8);
            try body.string(kv[0]);
            try body.string(kv[1]);
        }
        body.end(list);
    }

    /// The path of the collection behind the alias `default`, else `session`
    /// (Secret Service API 0.2, "Aliases"); caller frees. Null: neither exists.
    fn aliasCollection(bus: *dbus.Bus) Failure!?[]const u8 {
        for ([_][]const u8{ "default", "session" }) |alias| {
            var body: dbus.Body = .{ .gpa = bus.gpa };
            defer body.deinit();
            try body.string(alias);
            var m = try bus.call(.{ .destination = name, .path = root_path, .interface = iface, .member = "ReadAlias", .signature = "s", .body = body.out.items });
            defer m.deinit(bus.gpa);
            const path = try m.body.string();
            if (!std.mem.eql(u8, path, "/")) return try bus.gpa.dupe(u8, path);
        }
        return null;
    }

    /// The item's path, unlocked; caller frees. Null: there is none. Only the
    /// default collection is searched (`Collection.SearchItems`, as go-keyring
    /// does), the one `put` writes into: an item of the same id in another
    /// collection is not this id's.
    fn findItem(bus: *dbus.Bus, prompt: bool, id: Id) Failure!?[]const u8 {
        const collection = (try aliasCollection(bus)) orelse return null;
        defer bus.gpa.free(collection);
        var body: dbus.Body = .{ .gpa = bus.gpa };
        defer body.deinit();
        try attributes(&body, id);
        var m = try bus.call(.{ .destination = name, .path = collection, .interface = "org.freedesktop.Secret.Collection", .member = "SearchItems", .signature = "a{ss}", .body = body.out.items });
        defer m.deinit(bus.gpa);
        const end = try m.body.array(4);
        if (m.body.at >= end) return null;
        const path = try bus.gpa.dupe(u8, try m.body.string());
        errdefer bus.gpa.free(path);
        // (a collection answers with locked items too; an open one answers the unlock with `/`)
        try unlock(bus, prompt, path);
        return path;
    }

    fn unlock(bus: *dbus.Bus, prompt: bool, path: []const u8) Failure!void {
        var body: dbus.Body = .{ .gpa = bus.gpa };
        defer body.deinit();
        const list = try body.begin(4);
        try body.string(path);
        body.end(list);
        var m = try bus.call(.{ .destination = name, .path = root_path, .interface = iface, .member = "Unlock", .signature = "ao", .body = body.out.items });
        defer m.deinit(bus.gpa);
        m.body.at = try m.body.array(4); // what is open already
        try answerPrompt(bus, prompt, try m.body.string());
    }

    /// `/`: nothing is asked.
    fn answerPrompt(bus: *dbus.Bus, prompt: bool, path: []const u8) Failure!void {
        if (std.mem.eql(u8, path, "/")) return;
        if (!prompt) return error.Locked;
        var rule: dbus.Body = .{ .gpa = bus.gpa };
        defer rule.deinit();
        try rule.string("type='signal',sender='" ++ name ++ "',interface='org.freedesktop.Secret.Prompt',member='Completed'");
        var added = try bus.call(.{ .destination = "org.freedesktop.DBus", .path = "/org/freedesktop/DBus", .interface = "org.freedesktop.DBus", .member = "AddMatch", .signature = "s", .body = rule.out.items });
        added.deinit(bus.gpa);
        var window: dbus.Body = .{ .gpa = bus.gpa };
        defer window.deinit();
        try window.string("");
        // (the signal may come before the answer to the call)
        const serial = try bus.ask(.{ .destination = name, .path = path, .interface = "org.freedesktop.Secret.Prompt", .member = "Prompt", .signature = "s", .body = window.out.items });
        var m = try bus.signal(path, "org.freedesktop.Secret.Prompt", "Completed", serial);
        defer m.deinit(bus.gpa);
        if (try m.body.boolean()) return error.Dismissed;
    }
};

// ---- Windows ---------------------------------------------------------------

/// Generic credentials (wincred.h), kept on this computer for this user.
const windows = struct {
    const w = std.os.windows;
    const generic = 1;
    const persist_local_machine = 2;
    const not_found = 1168;
    const no_such_logon_session = 1312;

    const Credential = extern struct {
        flags: u32 = 0,
        type: u32 = generic,
        target: ?[*:0]const u16,
        comment: ?[*:0]const u16 = null,
        last_written: extern struct { low: u32 = 0, high: u32 = 0 } = .{},
        blob_size: u32,
        blob: ?[*]const u8,
        persist: u32 = persist_local_machine,
        attribute_count: u32 = 0,
        attributes: ?*anyopaque = null,
        alias: ?[*:0]const u16 = null,
        user: ?[*:0]const u16,
    };

    extern "advapi32" fn CredWriteW(credential: *const Credential, flags: u32) callconv(.winapi) w.BOOL;
    extern "advapi32" fn CredReadW(target: [*:0]const u16, type: u32, flags: u32, credential: *?*Credential) callconv(.winapi) w.BOOL;
    extern "advapi32" fn CredDeleteW(target: [*:0]const u16, type: u32, flags: u32) callconv(.winapi) w.BOOL;
    extern "advapi32" fn CredFree(buffer: *anyopaque) callconv(.winapi) void;

    fn failure() Error {
        return switch (@backingInt(w.GetLastError())) {
            no_such_logon_session => error.Unavailable, // (a network logon keeps none)
            else => error.StoreFailed,
        };
    }

    fn get(scratch: Allocator, gpa: Allocator, id: Id) Error!?[]u8 {
        const target = try targetOf(scratch, id);
        defer scratch.free(target);
        var found: ?*Credential = null;
        if (!CredReadW(target, generic, 0, &found).toBool()) {
            return if (@backingInt(w.GetLastError()) == not_found) null else failure();
        }
        const c = found.?;
        defer CredFree(c);
        const blob: []u8 = if (c.blob) |b| @constCast(b[0..c.blob_size]) else &.{};
        defer std.crypto.secureZero(u8, blob);
        return try gpa.dupe(u8, blob);
    }

    fn put(scratch: Allocator, id: Id, secret: []const u8) Error!void {
        const target = try targetOf(scratch, id);
        defer scratch.free(target);
        const user = std.unicode.wtf8ToWtf16LeAllocZ(scratch, id.account) catch |e| return bad(e);
        defer scratch.free(user);
        const c: Credential = .{ .target = target, .blob_size = @intCast(secret.len), .blob = secret.ptr, .user = user };
        if (!CredWriteW(&c, 0).toBool()) return failure();
    }

    fn delete(scratch: Allocator, id: Id) Error!bool {
        const target = try targetOf(scratch, id);
        defer scratch.free(target);
        if (CredDeleteW(target, generic, 0).toBool()) return true;
        return if (@backingInt(w.GetLastError()) == not_found) false else failure();
    }

    fn targetOf(a: Allocator, id: Id) Error![:0]u16 {
        const text = try targetName(a, id);
        defer a.free(text);
        return std.unicode.wtf8ToWtf16LeAllocZ(a, text) catch |e| return bad(e);
    }

    fn bad(e: anyerror) Error {
        return if (e == error.OutOfMemory) error.OutOfMemory else error.StoreFailed;
    }
};

/// Windows knows a credential by one name: `service:account`, where a `:` or
/// `%` in the service is escaped, so that two ids never share one.
fn targetName(a: Allocator, id: Id) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    for (id.service) |ch| switch (ch) {
        ':' => try out.appendSlice(a, "%3A"),
        '%' => try out.appendSlice(a, "%25"),
        else => try out.append(a, ch),
    };
    try out.append(a, ':');
    try out.appendSlice(a, id.account);
    return out.toOwnedSlice(a);
}

test {
    _ = dbus;
    _ = @import("tests.zig");
    _ = @import("fuzz_test.zig");
}

test "an id is checked before any store is asked" {
    const s: Store = .{ .gpa = std.testing.allocator, .io = undefined, .bus = "unix:path=/nonexistent" };
    const long: [max_id + 1]u8 = @splat('a');
    for ([_]Id{
        .{ .service = "", .account = "a" },
        .{ .service = "a", .account = "" },
        .{ .service = "a", .account = "b\x00c" },
        .{ .service = "a\x00", .account = "b" },
        .{ .service = "a", .account = &long },
        .{ .service = &long, .account = "a" },
    }) |id| {
        try std.testing.expectError(error.BadId, s.get(std.testing.allocator, id));
        try std.testing.expectError(error.BadId, s.put(id, "x", "secret"));
        try std.testing.expectError(error.BadId, s.delete(id));
    }
}

test targetName {
    const a = std.testing.allocator;
    for ([_]struct { Id, []const u8 }{
        .{ .{ .service = "Billing", .account = "novak@db:5432/crm" }, "Billing:novak@db:5432/crm" },
        .{ .{ .service = "a:b", .account = "c" }, "a%3Ab:c" },
        .{ .{ .service = "a", .account = "b:c" }, "a:b:c" },
        .{ .{ .service = "a%3Ab", .account = "c" }, "a%253Ab:c" },
    }) |c| {
        const t = try targetName(a, c[0]);
        defer a.free(t);
        try std.testing.expectEqualStrings(c[1], t);
    }
}

test "plain: what the caller is told of a failure" {
    var bus: dbus.Bus = .{ .gpa = std.testing.allocator, .r = undefined, .w = undefined };
    const is = struct {
        fn f(want: anyerror, got: anyerror) !void {
            try std.testing.expectEqualStrings(@errorName(want), @errorName(got));
        }
    }.f;
    try is(error.OutOfMemory, service.plain(&bus, error.OutOfMemory));
    try is(error.Locked, service.plain(&bus, error.Locked));
    try is(error.Dismissed, service.plain(&bus, error.Dismissed));
    try is(error.StoreFailed, service.plain(&bus, error.BusFailed));
    try is(error.StoreFailed, service.plain(&bus, error.BadMessage));
    try is(error.StoreFailed, service.plain(&bus, error.MessageTooLarge));
    // a refusal says there is no store only when the bus says nobody is there to ask
    for ([_][]const u8{ "ServiceUnknown", "NameHasNoOwner", "Spawn.ServiceNotFound", "Spawn.ExecFailed", "Spawn.ChildExited" }) |why| {
        const name = try std.fmt.allocPrint(std.testing.allocator, "org.freedesktop.DBus.Error.{s}", .{why});
        defer std.testing.allocator.free(name);
        bus.refusal_len = name.len;
        @memcpy(bus.refusal_buf[0..name.len], name);
        try is(error.Unavailable, service.plain(&bus, error.Refused));
    }
    for ([_][]const u8{
        "org.freedesktop.DBus.Error.Failed",
        "org.freedesktop.DBus.Error.AccessDenied",
        "org.freedesktop.DBus.Error.ServiceUnknownX",
        "org.freedesktop.Secret.Error.IsLocked",
        "ServiceUnknown",
        "",
    }) |name| {
        bus.refusal_len = name.len;
        @memcpy(bus.refusal_buf[0..name.len], name);
        try is(error.StoreFailed, service.plain(&bus, error.Refused));
    }
}

test "Link.close: the buffers are wiped and the stream is closed" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    var fds: [2]linux.fd_t = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &fds)));
    defer _ = linux.close(fds[1]);
    var l: service.Link = .{ .stream = .{ .socket = .{ .handle = fds[0], .address = .{ .ip4 = .loopback(0) } } } };
    @memset(&l.rb, 0xA5);
    @memset(&l.wb, 0xA5);
    l.close(.{ .gpa = std.testing.allocator, .io = std.testing.io });
    try std.testing.expect(std.mem.allEqual(u8, &l.rb, 0));
    try std.testing.expect(std.mem.allEqual(u8, &l.wb, 0));
    // closed: the number is no longer a descriptor
    try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(fds[0], linux.F.GETFD, 0)));
}

test "Link.abstract: a name as long as the address holds, and one byte more" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const ts = @import("testsock.zig");
    var name: [108]u8 = undefined; // all of sun_path: the NUL and 107 bytes of name
    name[0] = 0;
    const rest = try std.mem.print(name[1..], "secretstore-abstract-{d}-", .{std.os.linux.getpid()});
    @memset(name[1 + rest.len ..], 'z');
    const fd = try ts.listenAbstract(&name);
    defer _ = std.os.linux.close(fd);
    const stream = try service.Link.abstract(&name);
    stream.close(std.testing.io);

    var long: [109]u8 = @splat('z');
    long[0] = 0;
    try std.testing.expectError(error.Unavailable, service.Link.abstract(&long));
    // nobody listens under this name
    try std.testing.expectError(error.Unavailable, service.Link.abstract("\x00secretstore-nobody-listens"));
}

test "hash flooding: account names that collide do not make the memory store quadratic" {
    const gpa = std.testing.allocator;
    // Strings std's unseeded Wyhash puts on one probe chain (low 12 bits alike).
    const n = 2000;
    const keys = try gpa.create([n][12]u8);
    defer gpa.destroy(keys);
    var i: u64 = 0;
    for (keys) |*k| while (true) {
        _ = std.mem.print(k, "{x:0>12}", .{i}) catch unreachable;
        i += 1;
        var whole: [14]u8 = undefined;
        @memcpy(whole[0..2], "s\x00");
        @memcpy(whole[2..], k);
        if (std.hash.Wyhash.hash(0, &whole) & 0xfff == 0) break;
    };
    var mem: Memory = .init(gpa);
    defer mem.deinit();
    const s = mem.store(std.testing.io);
    keyedhash.test_compares = 0;
    for (keys) |*k| try s.put(.{ .service = "s", .account = k }, "label", "secret");
    try std.testing.expectEqual(@as(usize, n), mem.count());
    try std.testing.expect(keyedhash.test_compares < 20 * n);
}
