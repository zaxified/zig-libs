// SPDX-License-Identifier: MIT

//! The whole way: our machine under `matrix-client`, and matrix-sdk-crypto's
//! `OlmMachine` (`tools/sdk`) as the other side, through a real homeserver.
//! The recorded tests play the homeserver themselves; here its answers, event
//! ids, device lists and one-time key counts are those of a server.
//!
//! THIS IS A PROGRAM, NOT A TEST. `tools/live.sh` starts a server for it.
//!
//!   zig build interop-matrix-crypto -- <http://127.0.0.1:port> <crypto-oracle>
//!
//! The server has the accounts `alice` (ours) and `bob` (the SDK's) with the
//! password `pw-<name>-long`.

const std = @import("std");
const matrix_client = @import("matrix-client");
const matrix_crypto = @import("matrix-crypto");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Machine = matrix_crypto.Machine;
const Verification = matrix_crypto.Verification;

/// What everybody here shares. Nothing is freed: the program is short.
const World = struct {
    a: Allocator,
    io: std.Io,
    base: []const u8,
    child: std.process.Child,
    out: std.Io.File.Writer,
    in: std.Io.File.Reader,
    /// The encrypted room, once it exists.
    room: []const u8 = "",

    fn now(w: *World) i64 {
        return std.Io.Clock.real.now(w.io).toMilliseconds();
    }

    /// `x` as a `Value`, by way of its JSON text.
    fn json(w: *World, x: anytype) !Value {
        const text = try std.json.Stringify.valueAlloc(w.a, x, .{});
        return std.json.parseFromSliceLeaky(Value, w.a, text, .{});
    }

    /// One command to the SDK's program.
    fn sdk(w: *World, command: anytype) !Value {
        const line = try std.json.Stringify.valueAlloc(w.a, command, .{ .emit_null_optional_fields = false });
        try w.out.interface.writeAll(line);
        try w.out.interface.writeByte('\n');
        try w.out.interface.flush();
        const text = (try w.in.interface.takeDelimiter('\n')) orelse return error.PeerDied;
        const v = try std.json.parseFromSliceLeaky(Value, w.a, try w.a.dupe(u8, text), .{});
        if (v.object.get("error")) |e| {
            std.debug.print("the SDK refuses {s}: {s}\n", .{ line[0..@min(line.len, 300)], e.string });
            return error.SdkRefused;
        }
        return v.object.get("ok").?;
    }
};

const no_members: Value = .{ .object = .empty };

fn get(v: Value, name: []const u8) ?Value {
    if (v != .object) return null;
    const found = v.object.get(name) orelse return null;
    return if (found == .null) null else found;
}

fn str(v: Value, name: []const u8) []const u8 {
    const found = get(v, name) orelse return "";
    return if (found == .string) found.string else "";
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn check(ok: bool, what: []const u8) !void {
    std.debug.print("  {s} {s}\n", .{ if (ok) "ok  " else "FAIL", what });
    if (!ok) return error.CheckFailed;
}

/// One device of one account at the server.
const Device = struct {
    w: *World,
    c: matrix_client.Client,
    user: []const u8,
    id: []const u8,
    password: []const u8,
    refusal: matrix_client.Refusal = .{ .status = 0 },
    since: ?[]const u8 = null,

    fn login(d: *Device, w: *World, name: []const u8) !void {
        d.* = .{ .w = w, .c = try .init(w.io, std.heap.smp_allocator, w.base, .{ .allow_plain_http = true }), .user = undefined, .id = undefined, .password = try w.a.print("pw-{s}-long", .{name}) };
        errdefer d.c.deinit();
        try d.c.login(w.a, .{ .user = name, .secret = .{ .password = d.password }, .device_name = "interop" }, &d.refusal);
        const s = (try d.c.session()).?;
        defer d.c.freeSession(s);
        d.user = try w.a.dupe(u8, s.user_id);
        d.id = try w.a.dupe(u8, s.device_id);
    }

    fn ask(d: *Device, method: @FieldType(matrix_client.api.Request, "method"), target: []const u8, body: ?Value) !Value {
        const text: ?[]u8 = if (body) |b| try std.json.Stringify.valueAlloc(d.w.a, b, .{}) else null;
        const r: matrix_client.api.Request = .{ .method = method, .target = try d.w.a.dupe(u8, target), .body = text };
        return d.c.call(d.w.a, &r, &d.refusal) catch |err| {
            std.debug.print("{s} {t} {s}: {t} {d} {s} {s}\n", .{ d.user, method, target, err, d.refusal.status, d.refusal.errcode, d.refusal.message });
            return err;
        };
    }

    fn sync(d: *Device) !matrix_client.sync.Response {
        const r = try d.c.syncOnce(d.w.a, .{ .since = d.since, .timeout_ms = 0, .filter = "{\"room\":{\"timeline\":{\"limit\":100}}}" }, &d.refusal);
        if (r.skipped != 0) return error.ServerSentSomethingElse;
        d.since = r.next_batch;
        return r;
    }

    /// The new events of the room, each with its `room_id`.
    fn news(d: *Device, r: matrix_client.sync.Response) ![]const Value {
        var out: std.ArrayList(Value) = .empty;
        for (r.joined) |room| if (eql(room.room_id, d.w.room)) {
            if (room.timeline.limited and d.since != null and room.timeline.events.len >= 100) return error.TimelineTooLong;
            for (room.timeline.events) |e| if (e.state_key == null) {
                var v = e.raw;
                try v.object.put(d.w.a, "room_id", .{ .string = d.w.room });
                try out.append(d.w.a, v);
            };
        };
        return out.items;
    }

    /// The encrypted events of the room from the beginning, also those before we came.
    fn history(d: *Device) ![]const Value {
        const r = try d.ask(.get, try d.w.a.print("/_matrix/client/v3/rooms/{f}/messages?dir=f&limit=100", .{matrix_crypto.request.PathSegment{ .text = d.w.room }}), null);
        var out: std.ArrayList(Value) = .empty;
        for (get(r, "chunk").?.array.items) |e| if (eql(str(e, "type"), "m.room.encrypted")) {
            var v = e;
            try v.object.put(d.w.a, "room_id", .{ .string = d.w.room });
            try out.append(d.w.a, v);
        };
        return out.items;
    }

    fn sendPath(d: *Device, event_type: []const u8, txn: []const u8) ![]const u8 {
        return d.w.a.print("/_matrix/client/v3/rooms/{f}/send/{s}/{s}", .{ matrix_crypto.request.PathSegment{ .text = d.w.room }, event_type, txn });
    }

    fn upload(d: *Device, data: []const u8) ![]const u8 {
        var reader: std.Io.Reader = .fixed(data);
        return d.c.upload(d.w.a, null, "application/octet-stream", &reader, data.len, &d.refusal);
    }

    fn download(d: *Device, url: []const u8) ![]u8 {
        var out: std.Io.Writer.Allocating = .init(d.w.a);
        _ = try d.c.download(d.w.a, url, .{}, &out.writer, 1 << 20, &d.refusal);
        return out.toOwnedSlice();
    }
};

/// A message somebody has read.
const Heard = struct { content: Value, trust: ?matrix_crypto.Trust = null };

fn isVerification(e: Value) bool {
    return std.mem.startsWith(u8, str(e, "type"), "m.key.verification.") or
        eql(str(get(e, "content") orelse .null, "msgtype"), "m.key.verification.request");
}

fn textOf(heard: []const Heard, body: []const u8) ?Heard {
    for (heard) |h| if (eql(str(h.content, "body"), body)) return h;
    return null;
}

const Ours = struct {
    d: Device,
    memory: matrix_crypto.MemoryStore,
    sealed: matrix_crypto.SealedStore,
    m: Machine,
    members: []const []const u8 = &.{},
    heard: std.ArrayList(Heard) = .empty,

    fn open(o: *Ours) !void {
        try o.m.open(std.heap.smp_allocator, o.d.w.io, o.d.w.now(), o.sealed.store(), .{ .user = o.d.user, .device = o.d.id });
    }

    fn send(o: *Ours, r: matrix_crypto.Request) !void {
        const w = o.d.w;
        const method: @FieldType(matrix_client.api.Request, "method") = switch (r.method) {
            .POST => .post,
            .PUT => .put,
        };
        const answer = o.d.ask(method, r.target, r.body) catch |err| blk: {
            if (r.kind != .signing_keys_upload or err != error.Refused or o.d.refusal.status != 401) return err;
            var body = r.body;
            try body.object.put(w.a, "auth", try w.json(.{
                .type = "m.login.password",
                .identifier = .{ .type = "m.id.user", .user = o.d.user },
                .password = o.d.password,
            }));
            break :blk try o.d.ask(method, r.target, body);
        };
        _ = try o.m.completed(w.a, w.io, w.now(), &r.id, answer);
    }

    fn prepare(o: *Ours) !void {
        const w = o.d.w;
        for (0..20) |_| {
            const p = try o.m.prepareRoom(w.a, w.io, w.now(), w.room, o.members, .{ .history_visibility = .shared, .recipients = .all_devices });
            switch (p.state) {
                .ready => return if (p.left_out.len == 0) {} else error.SomebodyLeftOut,
                .blocked => return error.Blocked,
                .send_outgoing => for (try o.m.outgoing(w.a, w.io, w.now())) |r| if (r.kind != .room_message) try o.send(r),
            }
        }
        return error.NeverReady;
    }

    /// Send everything that waits; messages for the room encrypted.
    fn flush(o: *Ours) !void {
        const w = o.d.w;
        for (0..50) |_| {
            const out = try o.m.outgoing(w.a, w.io, w.now());
            if (out.len == 0) return;
            for (out) |r| {
                if (r.kind != .room_message) {
                    try o.send(r);
                    continue;
                }
                try o.prepare();
                try o.send(try r.encrypted(w.a, try o.m.encrypt(w.a, w.now(), w.room, r.room.?.event_type, r.body)));
            }
        }
        return error.NeverDone;
    }

    fn say(o: *Ours, content: Value) !void {
        const w = o.d.w;
        try o.prepare();
        var buf: [matrix_client.Client.txn_id_length]u8 = undefined;
        const encrypted = try o.m.encrypt(w.a, w.now(), w.room, "m.room.message", content);
        _ = try o.d.c.sendEvent(w.a, w.room, "m.room.encrypted", o.d.c.newTxnId(&buf), encrypted, &o.d.refusal);
    }

    fn sync(o: *Ours) !void {
        const w = o.d.w;
        const r = try o.d.sync();
        const events = try w.a.alloc(Value, r.to_device.len);
        for (events, r.to_device) |*v, e| v.* = e.raw;
        const result = try o.m.receiveSync(w.a, w.io, w.now(), .{
            .to_device = events,
            .devices_changed = r.devices_changed,
            .devices_left = r.devices_left,
            .one_time_keys = r.one_time_keys,
            .unused_fallback_keys = r.unused_fallback_keys,
            .next_batch = r.next_batch,
        });
        for (result.to_device) |e| switch (e) {
            .undecryptable, .ignored => {
                std.debug.print("a to-device event was not taken: {any}\n", .{e});
                return error.ToDeviceRefused;
            },
            else => {},
        };
        for (try o.d.news(r)) |e| {
            if (!eql(str(e, "type"), "m.room.encrypted")) continue;
            const plain = o.m.decrypt(w.a, w.room, e, .{}) catch |err| {
                std.debug.print("{s} from {s}: {t}\n", .{ str(e, "event_id"), str(e, "sender"), err });
                return err;
            };
            if (isVerification(plain.event)) {
                _ = try o.m.receiveRoomVerification(w.a, w.io, w.now(), w.room, plain.event);
            } else if (!eql(str(e, "sender"), o.d.user)) try o.heard.append(w.a, .{ .content = get(plain.event, "content").?, .trust = plain.trust });
        }
        try o.flush();
    }
};

const Theirs = struct {
    d: Device,
    /// Its name in the SDK's program.
    m: []const u8,
    heard: std.ArrayList(Heard) = .empty,

    fn open(t: *Theirs) !void {
        _ = try t.d.w.sdk(.{ .op = "new", .m = t.m, .user = t.d.user, .device = t.d.id, .gossip = true });
    }

    fn post(t: *Theirs, kind: []const u8, txn: []const u8, body: Value) !Value {
        const a = t.d.w.a;
        const at = "/_matrix/client/v3/";
        if (eql(kind, "keys_upload")) return t.d.ask(.post, at ++ "keys/upload", body);
        if (eql(kind, "keys_query")) return t.d.ask(.post, at ++ "keys/query", body);
        if (eql(kind, "keys_claim")) return t.d.ask(.post, at ++ "keys/claim", body);
        if (eql(kind, "signatures")) return t.d.ask(.post, at ++ "keys/signatures/upload", body);
        if (eql(kind, "to_device")) return t.d.ask(
            .put,
            try a.print(at ++ "sendToDevice/{s}/{s}", .{ str(body, "event_type"), txn }),
            try t.d.w.json(.{ .messages = get(body, "messages").? }),
        );
        if (eql(kind, "room_message")) {
            const content = try t.d.w.sdk(.{ .op = "encrypt", .m = t.m, .room = t.d.w.room, .type = str(body, "type"), .content = get(body, "content").? });
            return t.d.ask(.put, try t.d.sendPath("m.room.encrypted", txn), content);
        }
        std.debug.print("a request of kind {s}\n", .{kind});
        return error.UnknownRequest;
    }

    fn send(t: *Theirs, r: Value) !void {
        const id = str(r, "id");
        const kind = str(r, "kind");
        const answer = try t.post(kind, if (id.len != 0) id else "none", get(r, "body").?);
        if (id.len != 0) _ = try t.d.w.sdk(.{ .op = "sent", .m = t.m, .id = id, .kind = kind, .response = answer });
    }

    fn pump(t: *Theirs) !void {
        for (0..50) |_| {
            const out = (try t.d.w.sdk(.{ .op = "outgoing", .m = t.m })).array.items;
            if (out.len == 0) return;
            for (out) |r| try t.send(r);
        }
        return error.NeverDone;
    }

    fn bootstrap(t: *Theirs) !void {
        const r = try t.d.w.sdk(.{ .op = "bootstrap", .m = t.m, .reset = false });
        if (get(r, "keys_upload")) |u| try t.send(u);
        var body = get(r, "signing_keys").?;
        try body.object.put(t.d.w.a, "auth", try t.d.w.json(.{
            .type = "m.login.password",
            .identifier = .{ .type = "m.id.user", .user = t.d.user },
            .password = t.d.password,
        }));
        _ = try t.d.ask(.post, "/_matrix/client/v3/keys/device_signing/upload", body);
        _ = try t.post("signatures", "", get(r, "signatures").?);
    }

    fn share(t: *Theirs, users: []const []const u8) !void {
        const w = t.d.w;
        const missing = try w.sdk(.{ .op = "missing_sessions", .m = t.m, .users = users });
        if (missing != .null) try t.send(missing);
        for ((try w.sdk(.{ .op = "share", .m = t.m, .room = w.room, .users = users, .strategy = "all" })).array.items) |r| try t.send(r);
    }

    fn say(t: *Theirs, users: []const []const u8, content: Value) !void {
        try t.share(users);
        const buf = try t.d.w.a.create([matrix_client.Client.txn_id_length]u8);
        _ = try t.post("room_message", t.d.c.newTxnId(buf), try t.d.w.json(.{ .type = "m.room.message", .content = content }));
    }

    fn sync(t: *Theirs) !void {
        const w = t.d.w;
        const r = try t.d.sync();
        const events = try w.a.alloc(Value, r.to_device.len);
        for (events, r.to_device) |*v, e| v.* = e.raw;
        const none: []const []const u8 = &.{};
        const result = try w.sdk(.{
            .op = "sync",
            .m = t.m,
            .to_device = events,
            .device_lists = .{ .changed = r.devices_changed, .left = r.devices_left },
            .counts = r.one_time_keys orelse no_members,
            .fallback = r.unused_fallback_keys orelse none,
            .require = "untrusted",
        });
        for (get(result, "events").?.array.items) |e| if (get(e, "undecryptable") != null or get(e, "invalid") != null) {
            std.debug.print("the SDK does not take a to-device event: {s}\n", .{try std.json.Stringify.valueAlloc(w.a, e, .{})});
            return error.ToDeviceRefused;
        };
        for (try t.d.news(r)) |e| try t.read(e);
        try t.pump();
    }

    fn read(t: *Theirs, e: Value) !void {
        const w = t.d.w;
        if (!eql(str(e, "type"), "m.room.encrypted")) return;
        const plain = get(try w.sdk(.{ .op = "decrypt", .m = t.m, .room = w.room, .event = e, .require = "untrusted" }), "event").?;
        if (isVerification(plain)) {
            _ = try w.sdk(.{ .op = "room_event", .m = t.m, .event = plain });
        } else if (!eql(str(e, "sender"), t.d.user)) try t.heard.append(w.a, .{ .content = get(plain, "content").? });
    }

    fn act(t: *Theirs, user: []const u8, id: []const u8, what: []const u8) !void {
        for ((try t.d.w.sdk(.{ .op = "verification", .m = t.m, .user = user, .id = id, .act = what })).array.items) |r| try t.send(r);
    }
};

/// Everybody reads what the others have written.
fn round(o: *Ours, t: *Theirs) !void {
    try o.flush();
    try t.sync();
    try o.sync();
}

/// The comparison of emoji, from our request to both users' yes.
fn verify(o: *Ours, t: *Theirs, id: []const u8) !Verification {
    const w = o.d.w;
    try round(o, t);
    try t.act(o.d.user, id, "accept");
    try round(o, t);
    try o.m.startSas(w.io, w.now(), t.d.user, id);
    try round(o, t);
    try t.act(o.d.user, id, "accept_sas");
    for (0..3) |_| try round(o, t);
    const v = (try o.m.verification(w.a, t.d.user, id)) orelse return error.Forgotten;
    if (v.state != .compare) {
        std.debug.print("our state: {any}\n", .{v.state});
        return error.NotCompared;
    }
    const state = try w.sdk(.{ .op = "verification_state", .m = t.m, .user = o.d.user, .id = id });
    for (v.state.compare.decimals.?, get(state, "decimals").?.array.items) |ours, theirs| if (ours != theirs.integer) return error.OtherNumbers;
    try check(true, "both show the same three numbers");
    try o.m.confirmVerification(w.io, w.now(), t.d.user, id);
    try round(o, t);
    try t.act(o.d.user, id, "confirm");
    for (0..3) |_| try round(o, t);
    return (try o.m.verification(w.a, t.d.user, id)) orelse error.Forgotten;
}

pub fn main(init: std.process.Init) !u8 {
    const a = init.arena.allocator();
    const args = try init.minimal.args.toSlice(a);
    if (args.len != 3) {
        std.debug.print("usage: interop-matrix-crypto <http://127.0.0.1:port> <crypto-oracle>; see tools/live.sh\n", .{});
        return 2;
    }
    const w = try a.create(World);
    w.* = .{ .a = a, .io = init.io, .base = args[1], .child = try std.process.spawn(init.io, .{ .argv = &.{args[2]}, .stdin = .pipe, .stdout = .pipe }), .out = undefined, .in = undefined };
    defer w.child.kill(w.io);
    w.out = w.child.stdin.?.writer(w.io, try a.alloc(u8, 4096));
    w.in = w.child.stdout.?.reader(w.io, try a.alloc(u8, 4 << 20));
    try live(w);
    std.debug.print("interop-matrix-crypto: all done\n", .{});
    return 0;
}

fn live(w: *World) !void {
    const a = w.a;
    const io = w.io;

    std.debug.print("two accounts with cross-signing\n", .{});
    const alice = try a.create(Ours);
    alice.* = .{ .d = undefined, .memory = .init(std.heap.smp_allocator), .sealed = undefined, .m = undefined };
    var key: [matrix_crypto.SealedStore.key_length]u8 = undefined;
    try io.randomSecure(&key);
    alice.sealed.init(alice.memory.store(), std.heap.smp_allocator, io, &key);
    try alice.d.login(w, "alice");
    try alice.open();
    try alice.flush(); // whether the user has an identity already
    try alice.m.bootstrapCrossSigning(io, .missing);
    try alice.flush();
    const status = try alice.m.crossSigningStatus();
    std.debug.print("  our cross-signing: {any}\n", .{status});

    const bob = try a.create(Theirs);
    bob.* = .{ .d = undefined, .m = "bob" };
    try bob.d.login(w, "bob");
    try bob.open();
    try bob.pump();
    try bob.bootstrap();
    try bob.pump();

    std.debug.print("messages in an encrypted room\n", .{});
    const members: []const []const u8 = &.{ alice.d.user, bob.d.user };
    const created = try alice.d.ask(.post, "/_matrix/client/v3/createRoom", try w.json(.{
        .preset = "trusted_private_chat",
        .is_direct = true,
        .invite = members[1..],
        .initial_state = .{.{ .type = "m.room.encryption", .state_key = "", .content = .{ .algorithm = "m.megolm.v1.aes-sha2" } }},
    }));
    w.room = str(created, "room_id");
    _ = try bob.d.ask(.post, try a.print("/_matrix/client/v3/join/{f}", .{matrix_crypto.request.PathSegment{ .text = w.room }}), no_members);
    alice.members = members;
    try alice.m.trackUsers(members);
    _ = try w.sdk(.{ .op = "track", .m = bob.m, .users = members });
    try bob.pump();
    try round(alice, bob);
    try alice.say(try w.json(.{ .msgtype = "m.text", .body = "hello bob" }));
    try bob.sync();
    try check(textOf(bob.heard.items, "hello bob") != null, "the SDK reads our message");
    try bob.say(members, try w.json(.{ .msgtype = "m.text", .body = "hello alice" }));
    try alice.sync();
    const answer = textOf(alice.heard.items, "hello alice");
    try check(answer != null, "we read the SDK's message");
    std.debug.print("  its trust: {any}\n", .{answer.?.trust.?});

    std.debug.print("a restart\n", .{});
    alice.m.deinit();
    try alice.open();
    try check(eql(alice.m.nextBatch() orelse "", alice.d.since.?), "the machine goes on where it was");
    for ([_][]const u8{ "again 1", "again 2", "again 3" }) |text| {
        try alice.say(try w.json(.{ .msgtype = "m.text", .body = text }));
        try bob.sync();
        try check(textOf(bob.heard.items, text) != null, text);
    }

    std.debug.print("verification in the room\n", .{});
    _ = try alice.m.requestRoomVerification(io, w.now(), w.room, bob.d.user);
    try alice.flush();
    const asked = for (try alice.m.verifications(a)) |v| {
        if (v.state == .requested) break v.id;
    } else return error.NotAsked;
    const done = try verify(alice, bob, asked);
    std.debug.print("  our state: {any}\n", .{done.state});
    try check(done.state == .done, "our side is done");
    try check((try alice.m.identity(bob.d.user)).?.verified, "bob is verified here");
    try check(get(try w.sdk(.{ .op = "identity", .m = bob.m, .user = alice.d.user }), "verified").?.bool, "alice is verified there");
    try bob.say(members, try w.json(.{ .msgtype = "m.text", .body = "now you know me" }));
    try alice.sync();
    try check(textOf(alice.heard.items, "now you know me").?.trust.? == .verified, "his next message is trusted");

    std.debug.print("files\n", .{});
    const picture = try a.alloc(u8, 100_000);
    for (picture, 0..) |*b, i| b.* = @truncate(i *% 2654435761 >> 9);
    {
        const data = try a.dupe(u8, picture);
        var file: matrix_crypto.attachment.File = undefined;
        defer file.wipe();
        try matrix_crypto.attachment.encrypt(&file, io, data);
        const url = try alice.d.upload(data);
        try alice.say(try w.json(.{ .msgtype = "m.file", .body = "ours.bin", .file = try file.content(a, url) }));
        try bob.sync();
        const got = get(textOf(bob.heard.items, "ours.bin").?.content, "file").?;
        const plain = try w.sdk(.{ .op = "file_decrypt", .data = try base64(a, try bob.d.download(str(got, "url"))), .file = got });
        try check(eql(plain.string, try base64(a, picture)), "the SDK opens our file");
    }
    {
        const sealed = try w.sdk(.{ .op = "file_encrypt", .data = try base64(a, picture) });
        var info = get(sealed, "file").?;
        try info.object.put(a, "url", .{ .string = try bob.d.upload(try unbase64(a, str(sealed, "data"))) });
        try bob.say(members, try w.json(.{ .msgtype = "m.file", .body = "theirs.bin", .file = info }));
        try alice.sync();
        const got = get(textOf(alice.heard.items, "theirs.bin").?.content, "file").?;
        var file: matrix_crypto.attachment.File = undefined;
        defer file.wipe();
        try file.parse(got);
        const data = try alice.d.download(str(got, "url"));
        try matrix_crypto.attachment.decrypt(&file, data);
        try check(eql(data, picture), "we open the SDK's file");
    }

    std.debug.print("a new device of ours, running the SDK\n", .{});
    try alice.m.createBackup(io);
    try alice.flush();
    const backup = (try alice.m.backup(a)).?;
    try check(backup.waiting == 0, "all room keys are in the backup");
    const second = try a.create(Theirs);
    second.* = .{ .d = undefined, .m = "second" };
    try second.d.login(w, "alice");
    try second.open();
    try second.pump();
    const version = try second.d.ask(.get, "/_matrix/client/v3/room_keys/version", null);
    try check(eql(str(version, "version"), backup.version), "the server has our backup");
    const rooms = get(try second.d.ask(.get, try matrix_crypto.request.backupPath(a, backup.version, .all), null), "rooms").?;
    const imported = try w.sdk(.{ .op = "backup_import", .m = second.m, .key = (try alice.m.secret(a, "m.megolm_backup.v1")).?, .version = backup.version, .rooms = rooms });
    std.debug.print("  restored: {s}\n", .{try std.json.Stringify.valueAlloc(a, imported, .{})});
    // It reads the history that it was not there for.
    for (try second.d.history()) |e| {
        const plain = get(try w.sdk(.{ .op = "decrypt", .m = second.m, .room = w.room, .event = e, .require = "untrusted" }), "event").?;
        if (!isVerification(plain)) try second.heard.append(a, .{ .content = get(plain, "content").? });
    }
    for ([_][]const u8{ "hello bob", "hello alice", "again 3", "now you know me" }) |text|
        try check(textOf(second.heard.items, text) != null, text);

    std.debug.print("verification of that device\n", .{});
    _ = try second.d.sync(); // the room's history was read already
    try round(alice, second);
    const id = try alice.m.requestVerification(io, w.now(), alice.d.user, second.d.id);
    const ours = try verify(alice, second, &id);
    std.debug.print("  our state: {any}\n", .{ours.state});
    try check(ours.state == .done, "our side is done");
    const listed = (try alice.m.device(a, alice.d.user, second.d.id)).?;
    try check(listed.verified, "the device is verified here");
    try check(get(try w.sdk(.{ .op = "identity", .m = second.m, .user = alice.d.user }), "verified").?.bool, "our identity is verified there");
    _ = try w.sdk(.{ .op = "request_secrets", .m = second.m });
    try second.pump();
    for (0..3) |_| try round(alice, second);
    const keys = try w.sdk(.{ .op = "export_cross_signing", .m = second.m });
    var private: matrix_crypto.CrossSigningKeys = undefined;
    try alice.m.exportCrossSigning(&private);
    defer private.wipe();
    try check(eql(str(keys, "self_signing"), try base64(a, &private.self_signing.?)), "it got the self-signing key from us");
    try check(eql(str(keys, "user_signing"), try base64(a, &private.user_signing.?)), "and the user-signing key");

    // The new device takes part.
    try bob.say(members, try w.json(.{ .msgtype = "m.text", .body = "all three" }));
    try alice.sync();
    try second.sync();
    try check(textOf(alice.heard.items, "all three") != null and textOf(second.heard.items, "all three") != null, "a message for both devices");

    std.debug.print("what was written before the invitation\n", .{});
    try invited(alice, bob);
    try invitedBy(alice, bob);
    alice.m.deinit();
}

/// An encrypted room with a history that later members may read, and nobody else in it.
fn newRoom(d: *Device) !void {
    const created = try d.ask(.post, "/_matrix/client/v3/createRoom", try d.w.json(.{
        .preset = "private_chat",
        .initial_state = .{
            .{ .type = "m.room.encryption", .state_key = "", .content = .{ .algorithm = "m.megolm.v1.aes-sha2" } },
            .{ .type = "m.room.history_visibility", .state_key = "", .content = .{ .history_visibility = "shared" } },
        },
    }));
    d.w.room = str(created, "room_id");
}

fn invite(from: *Device, to: *Device) !void {
    const segment: matrix_crypto.request.PathSegment = .{ .text = from.w.room };
    _ = try from.ask(.post, try from.w.a.print("/_matrix/client/v3/rooms/{f}/invite", .{segment}), try from.w.json(.{ .user_id = to.user }));
    _ = try to.ask(.post, try from.w.a.print("/_matrix/client/v3/join/{f}", .{segment}), no_members);
}

/// Bob, with the SDK, reads what we wrote before we invited him.
fn invited(alice: *Ours, bob: *Theirs) !void {
    const w = alice.d.w;
    const a = w.a;
    try newRoom(&alice.d);
    alice.members = &.{alice.d.user};
    try alice.say(try w.json(.{ .msgtype = "m.text", .body = "before bob came" }));
    var file: matrix_crypto.attachment.File = undefined;
    const bundle = (try alice.m.makeKeyBundle(a, w.io, w.room, bob.d.user, &file)).?;
    defer file.wipe();
    const url = try alice.d.upload(bundle.data);
    for (0..10) |_| {
        const s = try alice.m.shareKeyBundle(a, w.io, w.room, bob.d.user, url, &file, .{});
        try alice.flush();
        if (s.state == .send_outgoing) continue;
        try check(s.state == .queued and s.devices == 1, "bob's device gets our bundle");
        break;
    } else return error.NeverShared;

    try bob.sync();
    const where = try w.sdk(.{ .op = "bundle_where", .m = bob.m, .room = w.room, .user = alice.d.user });
    const got = get(where, "file").?;
    const plain = try w.sdk(.{ .op = "file_decrypt", .data = try base64(a, try bob.d.download(str(got, "url"))), .file = got });
    const text = try unbase64(a, plain.string);
    _ = try w.sdk(.{ .op = "bundle_receive", .m = bob.m, .room = w.room, .user = alice.d.user, .bundle = try std.json.parseFromSliceLeaky(Value, a, text, .{}) });
    try invite(&alice.d, &bob.d);
    for (try bob.d.history()) |e| try bob.read(e);
    try check(textOf(bob.heard.items, "before bob came") != null, "the SDK reads what we wrote before");
    alice.members = &.{ alice.d.user, bob.d.user };
    try alice.say(try w.json(.{ .msgtype = "m.text", .body = "now he is here" }));
    try bob.sync();
    try check(textOf(bob.heard.items, "now he is here") != null, "and what we write now");
}

/// We read what Bob wrote before he invited us.
fn invitedBy(alice: *Ours, bob: *Theirs) !void {
    const w = alice.d.w;
    const a = w.a;
    const none: []const []const u8 = &.{};
    try newRoom(&bob.d);
    for ((try w.sdk(.{ .op = "share", .m = bob.m, .room = w.room, .users = none, .strategy = "all", .history_visibility = "shared" })).array.items) |r| try bob.send(r);
    const buf = try a.create([matrix_client.Client.txn_id_length]u8);
    _ = try bob.post("room_message", bob.d.c.newTxnId(buf), try w.json(.{ .type = "m.room.message", .content = .{ .msgtype = "m.text", .body = "before alice came" } }));
    const bundle = try w.sdk(.{ .op = "bundle_build", .m = bob.m, .room = w.room });
    const sealed = try w.sdk(.{ .op = "file_encrypt", .data = try base64(a, try std.json.Stringify.valueAlloc(a, bundle, .{})) });
    var file = get(sealed, "file").?;
    try file.object.put(a, "url", .{ .string = try bob.d.upload(try unbase64(a, str(sealed, "data"))) });
    const missing = try w.sdk(.{ .op = "missing_sessions", .m = bob.m, .users = &[_][]const u8{alice.d.user} });
    if (missing != .null) try bob.send(missing);
    for ((try w.sdk(.{ .op = "bundle_share", .m = bob.m, .user = alice.d.user, .content = .{ .room_id = w.room, .file = file } })).array.items) |r| try bob.send(r);

    try alice.m.expectKeyBundle(w.now(), w.room, bob.d.user);
    try alice.sync();
    const waiting = try alice.m.keyBundles(a, w.now());
    try check(waiting.len == 1 and waiting[0].state == .ready, "bob's bundle is here");
    const got = try alice.m.importKeyBundle(a, w.io, w.now(), w.room, try alice.d.download(waiting[0].url));
    try check(got.keys.len == 1 and eql(got.keys[0].given_by.?, bob.d.user), "it has the key of one session");
    try invite(&bob.d, &alice.d);
    const events = try alice.d.history();
    try check(events.len == 1, "the server shows what he wrote before");
    const read = try alice.m.decrypt(a, w.room, events[0], .{});
    try check(eql(str(get(read.event, "content").?, "body"), "before alice came"), "we read it");
    try check(read.trust == .unknown_device and eql(read.given_by.?, bob.d.user), "on his word that it is genuine");
}

fn base64(a: Allocator, data: []const u8) ![]const u8 {
    const encoder = std.base64.standard_no_pad.Encoder;
    return encoder.encode(try a.alloc(u8, encoder.calcSize(data.len)), data);
}

fn unbase64(a: Allocator, text: []const u8) ![]u8 {
    const decoder = std.base64.standard_no_pad.Decoder;
    const out = try a.alloc(u8, try decoder.calcSizeForSlice(text));
    try decoder.decode(out, text);
    return out;
}
