//! The client: what a line from the user and a `/sync` from the server do.
//!
//! Everything here runs on one task, the owner of the screen, the rooms and the
//! encryption machine. The order of a step is what keeps it right after a crash:
//! the rooms are stored before the machine takes the response, because the next
//! `/sync` starts where the MACHINE stands, and a response that was stored only
//! in the rooms comes again and does no harm.

const std = @import("std");
const matrix_client = @import("matrix-client");
const matrix_crypto = @import("matrix-crypto");
const matrix_json = @import("matrix-json");
const tz = @import("tz");
const history = @import("history.zig");
const keys = @import("keys.zig");
const term = @import("term.zig");
const Store = @import("store.zig").Store;

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Event = matrix_client.sync.Event;
const Room = matrix_client.rooms.Room;
const Clean = term.Clean;
const Set = std.StringArrayHashMapUnmanaged(void);

const page_size = 20;
/// Messages without a key that are tried again when a key comes.
const max_unreadable = 200;

pub const App = struct {
    gpa: Allocator,
    io: std.Io,
    screen: *term.Screen,
    store: *Store,
    client: *matrix_client.Client,
    machine: *matrix_crypto.Machine,
    rooms: matrix_client.Rooms,
    user: []const u8,
    device: []const u8,
    /// Encrypt only for devices that their owner has signed.
    strict: bool,
    /// Null: times are shown in UTC.
    zone: ?*const tz.Zone,

    refusal: matrix_client.Refusal = .{ .status = 0 },
    /// Why the last request got no answer.
    trouble: ?anyerror = null,
    /// The password, between its typing and the one request that asks for it.
    password: ?[]u8 = null,
    /// What the next line is, if it is not a message.
    asking: enum { nothing, password, page, recovery_key } = .nothing,

    /// The server wants to hear from the user once more before it takes new keys of
    /// the account. The question waits until the user is not in the middle of
    /// something else: what they type then may be the password.
    approval: enum { not_needed, needed, refused } = .not_needed,
    /// Where the user says yes, after a login in the browser; null: with the
    /// password. Owned.
    approval_page: ?[]const u8 = null,
    /// Which request that yes was for. Owned.
    approval_session: ?[]const u8 = null,
    /// The user says that it is done, until the server was told.
    approved: bool = false,

    /// The room on the screen.
    current: ?[]const u8 = null,
    prompt: []const u8 = "",
    /// Where the page before the oldest shown message begins.
    older: ?[]const u8 = null,
    /// A room that was just joined or made: opened when the server shows it.
    expected: ?[]const u8 = null,
    /// Events of `current` that are on the screen.
    shown: Set = .empty,
    /// Other rooms with new messages that the user was told about.
    noted: Set = .empty,
    /// Rooms whose whole member list is known. `/sync` brings only those who
    /// speak, and a message has to be encrypted for all.
    complete: Set = .empty,
    /// Rooms without encryption that the user writes to all the same.
    plain: Set = .empty,
    /// Warnings that were given already.
    told: Set = .empty,
    /// Room keys the backup was asked for.
    looked_up: Set = .empty,
    unreadable: std.ArrayList(Unreadable) = .empty,
    /// How each verification stood when it was last shown.
    verifications: std.StringArrayHashMapUnmanaged(std.meta.Tag(matrix_crypto.Verification.State)) = .empty,
    quit: bool = false,

    const Unreadable = struct { room: []const u8, session: []const u8, id: []const u8, event: []const u8 };

    pub fn now(app: *App) i64 {
        return std.Io.Clock.real.now(app.io).toMilliseconds();
    }

    pub fn say(app: *App, comptime fmt: []const u8, args: anytype) !void {
        try app.screen.print("* " ++ fmt, args);
    }

    /// Whether the client cannot go on after `err`.
    pub fn fatal(err: anyerror) bool {
        return switch (err) {
            error.LoggedOut, error.SoftLogout, error.Canceled, error.OutOfMemory, error.StoreFailed, error.Conflict, error.CorruptStore, error.WriteFailed => true,
            else => false,
        };
    }

    /// Tells the user about a failure of `what`, or passes on one that ends the program.
    pub fn complain(app: *App, what: []const u8, err: anyerror) !void {
        if (fatal(err)) return err;
        switch (err) {
            error.Refused => try app.say("{s}: the server refuses: {f} ({f})", .{ what, Clean{ .text = app.refusal.message }, Clean{ .text = app.refusal.errcode } }),
            error.Offline => try app.say("{s}: no answer from the server ({t})", .{ what, app.trouble orelse err }),
            else => try app.say("{s}: {t}", .{ what, err }),
        }
    }

    fn remember(app: *App, set: *Set, name: []const u8) !bool {
        const slot = try set.getOrPut(app.gpa, name);
        if (slot.found_existing) return false;
        slot.key_ptr.* = app.gpa.dupe(u8, name) catch |err| {
            _ = set.pop();
            return err;
        };
        return true;
    }

    fn forgetAll(app: *App, set: *Set) void {
        for (set.keys()) |k| app.gpa.free(k);
        set.clearRetainingCapacity();
    }

    fn replace(app: *App, slot: *?[]const u8, with: ?[]const u8) !void {
        const new = if (with) |t| try app.gpa.dupe(u8, t) else null;
        if (slot.*) |old| app.gpa.free(old);
        slot.* = new;
    }

    // ── requests ────────────────────────────────────────────────────────────

    pub fn call(app: *App, a: Allocator, made: matrix_client.api.Error!matrix_client.api.Request) !Value {
        var r = try made;
        defer r.deinit(app.gpa);
        return app.client.call(a, &r, &app.refusal) catch |err| return app.noAnswer(err);
    }

    /// `err` when the server said something, or nothing can go on; otherwise `error.Offline`.
    pub fn noAnswer(app: *App, err: matrix_client.client.Error) error{ Refused, LoggedOut, SoftLogout, Canceled, OutOfMemory, MalformedAnswer, AnswerTooBig, TooLarge, Offline } {
        switch (err) {
            error.Refused, error.LoggedOut, error.SoftLogout, error.Canceled, error.OutOfMemory, error.MalformedAnswer, error.AnswerTooBig, error.TooLarge => |e| return e,
            else => |e| {
                app.trouble = e;
                return error.Offline;
            },
        }
    }

    /// A GET, null when the server has nothing there.
    pub fn get(app: *App, a: Allocator, target: []const u8) !?Value {
        return app.call(a, .{ .method = .get, .target = try app.gpa.dupe(u8, target) }) catch |err| {
            if (err == error.Refused and app.refusal.status == 404) return null;
            return err;
        };
    }

    /// Sends what the encryption machine wants sent. What gets no answer stays
    /// there and is sent with the next step.
    pub fn flush(app: *App, a: Allocator) !void {
        for (0..50) |_| {
            var sent = false;
            for (try app.machine.outgoing(a, app.io, app.now())) |r| {
                if (try app.send(a, r)) sent = true;
            }
            if (!sent) return;
        }
    }

    /// `flush` where the user asked for nothing: the sync loop reports a lost connection.
    pub fn flushQuietly(app: *App, a: Allocator) !void {
        app.flush(a) catch |err| if (err != error.Offline) return err;
    }

    /// False: it has to wait. (`anyerror`, because `prepare` sends in its turn.)
    fn send(app: *App, a: Allocator, r: matrix_crypto.Request) anyerror!bool {
        var out = r;
        if (r.kind == .signing_keys_upload and app.approval != .not_needed) return false;
        if (r.kind == .room_message) if (app.rooms.get(r.room.?.id)) |room| if (room.encryption != null) {
            // A verification: whoever answers has to read it, so it goes to all devices.
            if (!try app.prepare(a, room.id, .all_devices, .once)) return false;
            const content = app.machine.encrypt(a, app.now(), room.id, r.room.?.event_type, r.body) catch |err| switch (err) {
                error.RoomNotReady => return false,
                else => return err,
            };
            out = try r.encrypted(a, content);
        };
        const answer = app.post(a, &out) catch |err| switch (err) {
            error.Offline => {
                try app.machine.failed(&r.id, .retry);
                return err;
            },
            error.Refused => {
                if (r.kind == .signing_keys_upload and app.refusal.status == 401) return app.consent(a, &out);
                const again = app.refusal.status == 429 or app.refusal.status >= 500;
                try app.machine.failed(&r.id, if (again) .retry else .refused);
                if (again) {
                    app.trouble = error.ServerBusy;
                    return error.Offline;
                }
                try app.complain(@tagName(r.kind), err);
                return true;
            },
            else => {
                if (fatal(err)) return err;
                // An answer that is none, from something between us and the server.
                try app.machine.failed(&r.id, .retry);
                app.trouble = err;
                return error.Offline;
            },
        };
        return app.answered(a, &r.id, answer);
    }

    fn post(app: *App, a: Allocator, r: *const matrix_crypto.Request) !Value {
        const target = try app.gpa.dupe(u8, r.target);
        const body = std.json.Stringify.valueAlloc(app.gpa, r.body, .{}) catch |err| {
            app.gpa.free(target);
            return err;
        };
        return app.call(a, .{
            .method = switch (r.method) {
                .POST => .post,
                .PUT => .put,
            },
            .target = target,
            .body = body,
        });
    }

    fn answered(app: *App, a: Allocator, id: *const matrix_crypto.RequestId, answer: Value) !bool {
        const result = app.machine.completed(a, app.io, app.now(), id, answer) catch |err| switch (err) {
            error.MalformedResponse => {
                try app.machine.failed(id, .retry);
                app.trouble = err;
                return error.Offline;
            },
            else => return err,
        };
        for (result.refused) |x| if (try app.once(a, "refused {s} {s}", .{ x.user, x.key }))
            try app.say("The server shows keys for {f} that cannot be right ({f}: {t}). They are not used.", .{ Clean{ .text = x.user }, Clean{ .text = x.key }, x.why });
        for (result.changed_users) |user| try app.lookAtIdentity(a, user);
        return true;
    }

    /// New cross-signing keys need the user's password again, or their yes in the browser.
    fn consent(app: *App, a: Allocator, r: *const matrix_crypto.Request) !bool {
        var again = r.*;
        if (app.password) |password| {
            try again.body.object.put(a, "auth", try json(a, .{
                .type = "m.login.password",
                .session = text(app.refusal.answer, "session"),
                .identifier = .{ .type = "m.id.user", .user = app.user },
                .password = password,
            }));
            app.forgetPassword();
        } else if (app.approved) {
            // The session the page was shown for, not the one of this last answer.
            app.approved = false;
            try again.body.object.put(a, "auth", try json(a, .{ .session = app.approval_session }));
        } else return app.wantApproval(r);
        const answer = app.post(a, &again) catch |err| {
            if (err == error.Refused and app.refusal.status == 401) return app.wantApproval(r);
            if (err != error.Refused) return err;
            try app.machine.failed(&r.id, .refused);
            try app.complain("keys of your account", err);
            return true;
        };
        return app.answered(a, &r.id, answer);
    }

    /// The request waits in the machine until the user has approved it, in the way
    /// the last answer asks for.
    fn wantApproval(app: *App, r: *const matrix_crypto.Request) !bool {
        const answer = app.refusal.answer;
        switch (approvalOf(answer)) {
            .password => try app.replace(&app.approval_page, null),
            .page => |uri| {
                try app.replace(&app.approval_page, uri);
                try app.replace(&app.approval_session, text(answer, "session"));
            },
            .unknown => {
                try app.machine.failed(&r.id, .refused);
                try app.say("The server wants an approval for the new keys of your account that this program cannot give. Others cannot verify you.", .{});
                return true;
            },
        }
        app.approval = .needed;
        return false;
    }

    /// Between two lines, when nothing has been typed yet.
    pub fn askForApproval(app: *App) !void {
        if (app.approval != .needed or app.asking != .nothing) return;
        if (app.approval_page) |uri| {
            try app.say("The server wants your yes for the new keys of your account. Give it on this page, then press Enter here; \"no\" is: not now.\n    {f}", .{Clean{ .text = uri }});
            return app.ask(.page);
        }
        try app.say("The server wants your password once more, to publish the new keys of your account. An empty line: not now.", .{});
        app.ask(.password);
    }

    fn notNow(app: *App) !void {
        app.approval = .refused;
        try app.say("Others cannot verify you until then. Start the program again to be asked again.", .{});
    }

    pub fn forgetPassword(app: *App) void {
        const p = app.password orelse return;
        std.crypto.secureZero(u8, p);
        app.gpa.free(p);
        app.password = null;
    }

    fn ask(app: *App, what: @FieldType(App, "asking")) void {
        app.asking = what;
        app.screen.hidden = what == .password or what == .recovery_key;
        app.screen.prompt = switch (what) {
            .nothing => if (app.prompt.len == 0) "> " else app.prompt,
            .password => "Password: ",
            .page => "Enter when done: ",
            .recovery_key => "Recovery key or passphrase: ",
        };
    }

    /// True the first time.
    fn once(app: *App, a: Allocator, comptime fmt: []const u8, args: anytype) !bool {
        return app.remember(&app.told, try a.print(fmt, args));
    }

    fn lookAtIdentity(app: *App, a: Allocator, user: []const u8) !void {
        const id = try app.machine.identity(user) orelse return;
        const name: Clean = .{ .text = user };
        if (id.verification_violation) {
            if (try app.once(a, "lost {s} {x}", .{ user, id.master_key }))
                try app.say("WARNING: {f} has new keys and is no longer the person you verified. Verify again (/verify), or accept it: /trust {f}", .{ name, name });
        } else if (id.pin_violation) {
            if (try app.once(a, "changed {s} {x}", .{ user, id.master_key }))
                try app.say("{f} has new keys: a new account setup, or somebody else. Nothing is sent to them until you accept it: /trust {f}", .{ name, name });
        }
    }

    // ── after the login, and on every start ─────────────────────────────────

    pub fn start(app: *App, a: Allocator) !void {
        defer app.forgetPassword();
        // Those that ended before the program was started are no news.
        for (try app.machine.verifications(a)) |v| if (v.state == .done or v.state == .cancelled)
            try app.verifications.put(app.gpa, try app.gpa.dupe(u8, v.id), v.state);
        if (app.machine.nextBatch() != null) try app.listRooms(a);
        try app.flush(a);
        app.machine.bootstrapCrossSigning(app.io, .missing) catch |err| switch (err) {
            error.IdentityExists, error.OwnIdentityUnknown => {},
            else => return err,
        };
        try app.flush(a);
        try keys.findBackup(app, a);
        const own = try app.machine.identity(app.user);
        if (own != null and !own.?.verified)
            try app.say("This device is new to your account. Verify it with /verify and another device of yours, or with /recover and your recovery key.", .{});
    }

    // ── what the server says ────────────────────────────────────────────────

    pub fn synced(app: *App, a: Allocator, r: *const matrix_client.sync.Response) !void {
        const first = app.machine.nextBatch() == null;
        try app.rooms.apply(r.*);
        if (r.joined.len + r.left.len + r.invited.len + r.knocked.len != 0) {
            var bytes: std.Io.Writer.Allocating = .init(a);
            try app.rooms.snapshot(&bytes.writer);
            try app.store.saveRooms(bytes.written());
        }

        const events = try a.alloc(Value, r.to_device.len);
        for (events, r.to_device) |*v, e| v.* = e.raw;
        const result = try app.machine.receiveSync(a, app.io, app.now(), .{
            .to_device = events,
            .devices_changed = r.devices_changed,
            .devices_left = r.devices_left,
            .one_time_keys = r.one_time_keys,
            .unused_fallback_keys = r.unused_fallback_keys,
            .next_batch = r.next_batch,
        });

        // Whose devices have to be known before their messages are shown.
        var senders: std.ArrayList([]const u8) = .empty;
        for (r.joined) |u| if (app.rooms.get(u.room_id)) |room| if (room.encryption != null) {
            for (u.timeline.events) |e| {
                if (e.sender) |s| try senders.append(a, s);
                if (left(e)) try app.machine.discardRoomKey(room.id);
            }
        };
        if (senders.items.len != 0) try app.machine.trackUsers(senders.items);
        try app.flushQuietly(a);

        for (result.to_device) |e| switch (e) {
            .room_key => |k| try app.readAgain(a, k.room, k.session_id),
            .secret => |name| if (std.mem.eql(u8, name, "m.megolm_backup.v1")) {
                try keys.findBackup(app, a);
                try app.backupOpened(a);
            },
            .request => |q| if (q.answer == .unverified_device and try app.once(a, "asks {s}", .{q.device}))
                try app.say("Your device {f} asks for keys. If it is yours, verify it: /verify", .{Clean{ .text = q.device }}),
            .decrypted, .verification, .plaintext, .undecryptable, .ignored, .key_bundle => {},
        };
        try history.take(app, a);

        for (r.invited) |p| if (app.number(p.room_id)) |n| {
            try app.screen.begin();
            try app.screen.out.print("* Invitation to [{d}] ", .{n});
            try app.writeRoomName(a, app.rooms.get(p.room_id).?);
            for (p.state) |e| if (std.mem.eql(u8, e.kind, "m.room.member") and std.mem.eql(u8, e.state_key orelse "", app.user))
                try app.screen.out.print(" from {f}", .{Clean{ .text = e.sender orelse "somebody" }});
            try app.screen.out.print(": /join {d}\n", .{n});
            try app.screen.end();
        };
        if (!first) for (r.joined) |u| {
            const current = app.isCurrent(u.room_id);
            // Who left in the part that is missing is not in the response.
            if (u.timeline.limited) if (app.complete.fetchOrderedRemove(u.room_id)) |old| app.gpa.free(old.key);
            if (current and u.timeline.limited) try app.say("Messages are missing here: /room shows the latest.", .{});
            try app.timeline(a, u.room_id, u.timeline.events, .{ .show = current, .fresh = true });
            if (current) app.markRead(a, u.timeline.events);
        };
        if (first) try app.listRooms(a);
        if (app.expected) |id| if (app.rooms.get(id)) |room| if (room.membership == .joined) {
            const open = try a.dupe(u8, id);
            try app.replace(&app.expected, null);
            app.enter(a, open) catch |err| try app.complain("the room", err);
        };
        if (app.current) |id| if (app.rooms.get(id).?.membership == .left) {
            try app.say("You are no longer in this room.", .{});
            try app.leaveScreen();
        } else try app.namePrompt(a);
        try app.showVerifications(a);
    }

    fn left(e: Event) bool {
        if (!std.mem.eql(u8, e.kind, "m.room.member")) return false;
        const m = e.text("membership") orelse return false;
        return std.mem.eql(u8, m, "leave") or std.mem.eql(u8, m, "ban");
    }

    fn isCurrent(app: *App, room_id: []const u8) bool {
        return if (app.current) |c| std.mem.eql(u8, c, room_id) else false;
    }

    /// Our own devices see how far we have read; nobody else does.
    fn markRead(app: *App, a: Allocator, events: []const Event) void {
        var i = events.len;
        while (i != 0) {
            i -= 1;
            const id = events[i].event_id orelse continue;
            if (events[i].state_key != null) continue;
            // A receipt that is lost is made up by the next one.
            _ = app.call(a, matrix_client.api.receipt(app.gpa, app.current.?, id, .private)) catch {};
            return;
        }
    }

    // ── messages ────────────────────────────────────────────────────────────

    const How = struct {
        show: bool,
        /// It came just now, not out of the history.
        fresh: bool,
    };

    fn timeline(app: *App, a: Allocator, room_id: []const u8, events: []const Event, how: How) !void {
        const room = app.rooms.get(room_id) orelse return;
        var missing = false;
        for (events) |e| {
            if (e.event_id) |id| if (how.show and !try app.remember(&app.shown, id)) continue;
            if (!std.mem.eql(u8, e.kind, "m.room.encrypted")) {
                // In a room without encryption it goes without saying.
                try app.take(a, room, e, if (room.encryption != null) "not encrypted" else "-", how);
                continue;
            }
            if (e.state_key != null or e.content.object.count() == 0) {
                if (how.show) try app.line(a, room, e, "(deleted)", "?");
                continue;
            }
            const plain = app.read(a, room.id, e.raw) catch |err| {
                if (fatal(err)) return err;
                if (how.show) {
                    if (err == error.MissingRoomKey or err == error.UnknownMessageIndex) {
                        if (how.fresh) try app.line(a, room, e, "(no key for this message yet)", "?");
                        missing = true;
                        try app.keepUnreadable(a, room.id, e);
                    } else try app.line(a, room, e, try a.print("(cannot be read: {t})", .{err}), "?");
                }
                continue;
            };
            const inner = Event.from(plain.event) orelse continue;
            try app.take(a, room, inner, try app.mark(inner, plain.trust), how);
        }
        if (missing and !how.fresh)
            try app.say("This device has no key yet for some of these messages. They are shown when it comes.", .{});
    }

    /// What is known of the sender. Every line has a note, and has it in front of
    /// everything the sender wrote, so that none can be made up.
    fn mark(app: *App, e: Event, trust: matrix_crypto.Trust) ![]const u8 {
        return switch (trust) {
            .unknown_device => "sender not proven",
            .unsigned_device => "unverified device",
            .verification_violation => "KEYS CHANGED",
            .unverified_user => blk: {
                const id = try app.machine.identity(e.sender orelse "") orelse break :blk "unverified";
                break :blk if (id.pin_violation) "KEYS CHANGED" else "unverified";
            },
            .verified => "verified",
        };
    }

    /// Decrypts an event, with a key out of the backup if there is one. When
    /// there is none, our other devices are asked: the answer comes with a later sync.
    fn read(app: *App, a: Allocator, room: []const u8, event: Value) !matrix_crypto.machine.Machine.Decrypted {
        return app.machine.decrypt(a, room, event, .{}) catch |err| {
            if (err != error.MissingRoomKey and err != error.UnknownMessageIndex) return err;
            if (try keys.fromBackup(app, a, room, text(member(event, "content"), "session_id") orelse return err))
                return app.machine.decrypt(a, room, event, .{});
            app.machine.requestRoomKey(app.io, app.now(), room, event, false) catch |e| if (fatal(e)) return e;
            try app.flushQuietly(a);
            return err;
        };
    }

    pub fn lookUpOnce(app: *App, a: Allocator, room: []const u8, session: []const u8) !bool {
        return app.remember(&app.looked_up, try a.print("{s} {s}", .{ room, session }));
    }

    /// The backup can be read now: look there for what had no key.
    pub fn backupOpened(app: *App, a: Allocator) !void {
        app.forgetAll(&app.looked_up);
        try app.readAgain(a, null, "");
    }

    fn keepUnreadable(app: *App, a: Allocator, room: []const u8, e: Event) !void {
        const id = e.event_id orelse return;
        for (app.unreadable.items) |u| if (std.mem.eql(u8, u.id, id)) return; // the room was opened again
        if (app.unreadable.items.len == max_unreadable) app.freeUnreadable(app.unreadable.orderedRemove(0));
        try app.unreadable.ensureUnusedCapacity(app.gpa, 1);
        const own_room = try app.gpa.dupe(u8, room);
        errdefer app.gpa.free(own_room);
        const session = try app.gpa.dupe(u8, text(e.content, "session_id") orelse "");
        errdefer app.gpa.free(session);
        const own_id = try app.gpa.dupe(u8, id);
        errdefer app.gpa.free(own_id);
        const event = try app.gpa.dupe(u8, try std.json.Stringify.valueAlloc(a, e.raw, .{}));
        app.unreadable.appendAssumeCapacity(.{ .room = own_room, .session = session, .id = own_id, .event = event });
    }

    fn freeUnreadable(app: *App, u: Unreadable) void {
        app.gpa.free(u.room);
        app.gpa.free(u.session);
        app.gpa.free(u.id);
        app.gpa.free(u.event);
    }

    /// A key came: show what it opens. `room` null: try everything.
    pub fn readAgain(app: *App, a: Allocator, room: ?[]const u8, session: []const u8) !void {
        var i: usize = 0;
        while (i < app.unreadable.items.len) {
            const u = app.unreadable.items[i];
            const matches = room == null or (std.mem.eql(u8, u.room, room.?) and std.mem.eql(u8, u.session, session));
            if (!matches) {
                i += 1;
                continue;
            }
            const event = try matrix_json.parse(a, u.event, .{ .duplicate_keys = .last });
            const plain = app.read(a, u.room, event) catch |err| {
                if (fatal(err)) return err;
                i += 1;
                continue;
            };
            if (app.rooms.get(u.room)) |r| if (app.isCurrent(u.room)) if (Event.from(plain.event)) |e|
                try app.take(a, r, e, try app.mark(e, plain.trust), .{ .show = true, .fresh = false });
            app.freeUnreadable(app.unreadable.orderedRemove(i));
        }
    }

    /// An event that can be read.
    fn take(app: *App, a: Allocator, room: *const Room, e: Event, note: []const u8, how: How) !void {
        const message = std.mem.eql(u8, e.kind, "m.room.message");
        if (std.mem.startsWith(u8, e.kind, "m.key.verification.") or
            (message and std.mem.eql(u8, e.text("msgtype") orelse "", "m.key.verification.request")))
        {
            if (how.fresh) _ = try app.machine.receiveRoomVerification(a, app.io, app.now(), room.id, e.raw);
            return;
        }
        if (!how.show) {
            if (message and !std.mem.eql(u8, e.sender orelse "", app.user) and try app.remember(&app.noted, room.id)) {
                try app.screen.begin();
                try app.screen.out.print("* New in [{d}] ", .{app.number(room.id).?});
                try app.writeRoomName(a, room);
                try app.screen.out.writeByte('\n');
                try app.screen.end();
            }
            return;
        }
        if (message or std.mem.eql(u8, e.kind, "m.sticker")) {
            const body = e.text("body") orelse "";
            const kind = e.text("msgtype") orelse "";
            if (std.mem.eql(u8, kind, "m.emote")) return app.line(a, room, e, try a.print("* {s}", .{body}), note);
            for ([_][]const u8{ "image", "file", "audio", "video" }) |name| if (std.mem.eql(u8, kind, try a.print("m.{s}", .{name})))
                return app.line(a, room, e, try a.print("[{s}] {s}", .{ name, body }), note);
            return app.line(a, room, e, if (e.content.object.count() == 0) "(deleted)" else body, note);
        }
        if (e.state_key == null) return;
        if (std.mem.eql(u8, e.kind, "m.room.member")) {
            const membership = e.text("membership") orelse return;
            const before = text(member(member(e.raw, "unsigned"), "prev_content"), "membership") orelse "";
            if (std.mem.eql(u8, before, membership)) return; // a new name or picture
            const verb = if (std.mem.eql(u8, membership, "join"))
                "joined"
            else if (std.mem.eql(u8, membership, "invite"))
                "was invited"
            else if (std.mem.eql(u8, membership, "leave"))
                "left"
            else if (std.mem.eql(u8, membership, "ban")) "was banned" else return;
            try app.say("{f} {s}", .{ Clean{ .text = e.state_key.? }, verb });
        } else if (std.mem.eql(u8, e.kind, "m.room.encryption")) {
            try app.say("Messages here are encrypted.", .{});
        } else if (std.mem.eql(u8, e.kind, "m.room.name")) {
            try app.say("The room is called {f}", .{Clean{ .text = e.text("name") orelse "nothing" }});
        }
    }

    /// `12:34 [note] Alice: the message`
    fn line(app: *App, a: Allocator, room: *const Room, e: Event, body: []const u8, note: []const u8) !void {
        const w = app.screen.out;
        try app.screen.begin();
        try app.writeTime(w, e.origin_server_ts orelse app.now());
        try w.print(" [{s}] ", .{note});
        var name: std.Io.Writer.Allocating = .init(a);
        try room.writeMemberName(&name.writer, e.sender orelse "?");
        try w.print("{f}: {f}", .{ Clean{ .text = name.written() }, Clean{ .text = body, .indent = 6 } });
        try w.writeByte('\n');
        try app.screen.end();
    }

    /// The time, and the day unless it is today.
    fn writeTime(app: *App, w: *std.Io.Writer, ms: i64) !void {
        const when = local(app.zone, ms);
        if (@divFloor(when, 86400) != @divFloor(local(app.zone, app.now()), 86400)) {
            const day: std.time.epoch.EpochDay = .{ .day = @intCast(@divFloor(when, 86400)) };
            const year = day.calculateYearDay();
            const month = year.calculateMonthDay();
            try w.print("{d}-{d:0>2}-{d:0>2} ", .{ year.year, month.month.numeric(), month.day_index + 1 });
        }
        const s: u32 = @intCast(@mod(when, 86400));
        try w.print("{d:0>2}:{d:0>2}", .{ s / 3600, s / 60 % 60 });
    }

    // ── writing ─────────────────────────────────────────────────────────────

    fn speak(app: *App, a: Allocator, body: []const u8) !void {
        const id = app.current orelse return app.say("Open a room first: /rooms, /room NUMBER", .{});
        const content = try json(a, .{ .msgtype = "m.text", .body = body });
        var kind: []const u8 = "m.room.message";
        var sent = content;
        // Also how it looks when the server hides that the room is encrypted.
        if (app.rooms.get(id).?.encryption == null and !app.plain.contains(id))
            return app.say("Not sent: this room is NOT encrypted, its servers can read everything. /plain if you want to write here all the same.", .{});
        if (app.rooms.get(id).?.encryption != null) {
            for (0..5) |_| {
                if (!try app.prepare(a, id, if (app.strict) .cross_signed else .all_devices, .always)) return;
                sent = app.machine.encrypt(a, app.now(), id, kind, content) catch |err| switch (err) {
                    error.RoomNotReady => continue, // somebody's devices changed this moment
                    else => return err,
                };
                kind = "m.room.encrypted";
                break;
            } else return error.RoomNotReady;
        }
        var buf: [matrix_client.Client.txn_id_length]u8 = undefined;
        const txn = app.client.newTxnId(&buf);
        // With the same transaction the server makes one event of any number of tries.
        for (0..3) |try_number| {
            const answer = app.call(a, matrix_client.api.sendEvent(app.gpa, id, kind, txn, sent)) catch |err| {
                if (err != error.Offline or try_number == 2) return err;
                try std.Io.sleep(app.io, .fromSeconds(1), .awake);
                continue;
            };
            const event_id = text(answer, "event_id") orelse return error.MalformedAnswer;
            _ = try app.remember(&app.shown, event_id);
            return app.line(a, app.rooms.get(id).?, .{
                .kind = kind,
                .sender = app.user,
                .state_key = null,
                .event_id = event_id,
                .origin_server_ts = app.now(),
                .content = content,
                .raw = content,
            }, body, "me");
        }
    }

    const Visibility = @FieldType(matrix_crypto.RoomSettings, "history_visibility");

    fn visibilityOf(a: Allocator, room: *const Room) !Visibility {
        return std.meta.stringToEnum(Visibility, text(try room.stateContent(a, "m.room.history_visibility", "") orelse .null, "history_visibility") orelse "shared") orelse .shared;
    }

    /// Gets the room's key to everybody who may read it. False: the user has to
    /// decide something first, and was told what.
    fn prepare(app: *App, a: Allocator, id: []const u8, recipients: @FieldType(matrix_crypto.RoomSettings, "recipients"), tell: enum { always, once }) !bool {
        try app.loadMembers(a, id);
        const room = app.rooms.get(id).?;
        const visibility = try visibilityOf(a, room);
        const rules = try room.stateContent(a, "m.room.encryption", "") orelse Value.null;
        const settings: matrix_crypto.RoomSettings = .{
            .rotation_period_ms = number64(rules, "rotation_period_ms"),
            .rotation_period_msgs = number64(rules, "rotation_period_msgs"),
            .history_visibility = visibility,
            .recipients = recipients,
        };
        var members: std.ArrayList([]const u8) = .empty;
        for (room.members.keys(), room.members.values()) |user, m| switch (m.membership) {
            .join => try members.append(a, user),
            // Whoever is invited may read what is written from now on.
            .invite => if (visibility != .joined) try members.append(a, user),
            .knock, .leave, .ban => {},
        };
        for (0..20) |_| {
            const p = try app.machine.prepareRoom(a, app.io, app.now(), id, members.items, settings);
            switch (p.state) {
                .ready => {
                    for (p.left_out) |x| if (try app.once(a, "out {s} {s} {s} {t}", .{ id, x.user, x.device orelse "", x.why })) {
                        if (x.device) |d|
                            try app.say("{f} cannot read this on the device {f}: {t}", .{ Clean{ .text = x.user }, Clean{ .text = d }, x.why })
                        else
                            try app.say("{f} cannot read this: {t}", .{ Clean{ .text = x.user }, x.why });
                    };
                    return true;
                },
                .blocked => {
                    for (p.blocked) |x| if (tell == .always or try app.once(a, "blocked {s} {s} {t}", .{ id, x.user, x.why })) switch (x.why) {
                        .identity_changed => try app.say("Not sent: {f} has new keys. Accept them with /trust {f}", .{ Clean{ .text = x.user }, Clean{ .text = x.user } }),
                        .verification_lost => try app.say("Not sent: {f} is no longer the person you verified. /verify again, or /trust {f}", .{ Clean{ .text = x.user }, Clean{ .text = x.user } }),
                        .unsigned_devices => for (x.devices) |d|
                            try app.say("Not sent: {f}, whom you verified, has a device that is not signed. /trust {f} {f}, or /block", .{ Clean{ .text = x.user }, Clean{ .text = x.user }, Clean{ .text = d } }),
                    };
                    return false;
                },
                .send_outgoing => for (try app.machine.outgoing(a, app.io, app.now())) |r| {
                    // Those have to wait for this very room key.
                    if (r.kind != .room_message) _ = try app.send(a, r);
                },
            }
        }
        return error.RoomNotReady;
    }

    fn loadMembers(app: *App, a: Allocator, id: []const u8) !void {
        if (app.complete.contains(id)) return;
        const page = try matrix_client.sync.parsePage(a, try app.call(a, matrix_client.api.members(app.gpa, id)));
        const room = app.rooms.get(id).?;
        var counts: matrix_client.sync.Summary = .{ .joined = 0, .invited = 0 };
        for (page.events) |e| {
            const membership = e.text("membership") orelse continue;
            if (std.mem.eql(u8, membership, "join")) counts.joined.? += 1;
            if (std.mem.eql(u8, membership, "invite")) counts.invited.? += 1;
        }
        // As a sync would bring them. Later syncs keep the list whole.
        try app.rooms.apply(.{
            .next_batch = try a.dupe(u8, app.rooms.next_batch orelse ""),
            .joined = &.{.{
                .room_id = id,
                .state = page.events,
                .summary = counts,
                .unread = .{ .highlights = room.highlights, .notifications = room.notifications },
            }},
        });
        _ = try app.remember(&app.complete, id);
    }

    // ── rooms ───────────────────────────────────────────────────────────────

    /// A room keeps its number as long as the program runs.
    pub fn number(app: *App, id: []const u8) ?usize {
        return (app.rooms.map.getIndex(id) orelse return null) + 1;
    }

    fn writeRoomName(app: *App, a: Allocator, room: *const Room) !void {
        try app.screen.out.print("{f}", .{Clean{ .text = try app.roomName(a, room) }});
    }

    fn roomName(app: *App, a: Allocator, room: *const Room) ![]const u8 {
        var name: std.Io.Writer.Allocating = .init(a);
        try room.writeName(&name.writer, app.user);
        return name.written();
    }

    fn listRooms(app: *App, a: Allocator) !void {
        try app.screen.begin();
        const w = app.screen.out;
        var any = false;
        for (app.rooms.map.values(), 1..) |room, n| {
            if (room.membership != .joined and room.membership != .invited) continue;
            any = true;
            try w.print("  [{d}] ", .{n});
            try app.writeRoomName(a, room);
            if (room.membership == .invited) {
                try w.print(" (invitation: /join {d})", .{n});
            } else {
                if (room.encryption == null) try w.writeAll(" (not encrypted)");
                if (room.notifications != 0) try w.print(" {d} new", .{room.notifications});
            }
            try w.writeByte('\n');
        }
        if (!any) try w.writeAll("* No rooms yet: /dm @somebody:example.org\n");
        try app.screen.end();
    }

    fn findRoom(app: *App, name: []const u8) !*const Room {
        if (std.fmt.parseInt(usize, name, 10)) |n| {
            if (n == 0 or n > app.rooms.map.count()) return error.NoSuchRoom;
            return app.rooms.map.values()[n - 1];
        } else |_| {}
        if (app.rooms.get(name)) |room| return room;
        for (app.rooms.map.values()) |room| if (room.canonical_alias) |alias| if (std.mem.eql(u8, alias, name)) return room;
        return error.NoSuchRoom;
    }

    fn enter(app: *App, a: Allocator, id: []const u8) !void {
        const room = app.rooms.get(id).?;
        if (room.membership != .joined) return error.NotInTheRoom;
        try app.loadMembers(a, id);
        try app.leaveScreen();
        try app.replace(&app.current, id);
        const name = try app.roomName(a, room);
        try app.namePrompt(a);
        if (app.noted.fetchOrderedRemove(id)) |old| app.gpa.free(old.key);
        var present: usize = 0;
        for (room.members.values()) |m| present += @intFromBool(m.membership == .join);
        for (room.members.keys()) |who| try app.lookAtIdentity(a, who);
        try app.screen.print("── [{d}] {f} ── {s}, {d} member{s} ──", .{ app.number(id).?, Clean{ .text = name }, if (room.encryption != null) "encrypted" else "NOT encrypted", present, if (present == 1) "" else "s" });
        try app.showPage(a, null);
    }

    fn namePrompt(app: *App, a: Allocator) !void {
        const name = try app.roomName(a, app.rooms.get(app.current.?).?);
        const open = app.rooms.get(app.current.?).?.encryption == null;
        const prompt = try app.gpa.dupe(u8, try a.print("{s}{s}> ", .{ name[0..utf8Cut(name, 30)], if (open) " (NOT encrypted)" else "" }));
        if (app.prompt.len != 0) app.gpa.free(app.prompt);
        app.prompt = prompt;
        app.ask(app.asking);
    }

    fn leaveScreen(app: *App) !void {
        try app.replace(&app.current, null);
        try app.replace(&app.older, null);
        app.forgetAll(&app.shown);
        if (app.prompt.len != 0) app.gpa.free(app.prompt);
        app.prompt = "";
        app.ask(app.asking);
    }

    fn showPage(app: *App, a: Allocator, from: ?[]const u8) !void {
        const id = app.current.?;
        const page = try matrix_client.sync.parsePage(a, try app.call(a, matrix_client.api.messages(app.gpa, id, .{ .from = from, .limit = page_size })));
        const events = try a.dupe(Event, page.events);
        std.mem.reverse(Event, events);
        if (app.rooms.get(id).?.encryption != null) {
            const senders = try a.alloc([]const u8, events.len);
            for (senders, events) |*s, e| s.* = e.sender orelse app.user;
            try app.machine.trackUsers(senders);
            try app.flushQuietly(a);
        }
        try app.timeline(a, id, events, .{ .show = true, .fresh = false });
        try app.replace(&app.older, page.end);
        if (from == null) app.markRead(a, events);
    }

    fn create(app: *App, a: Allocator, options: Value) !void {
        var o = options;
        // Encryption is in the room from its first moment, and cannot be turned off.
        try o.object.put(a, "initial_state", try json(a, .{.{
            .type = "m.room.encryption",
            .state_key = "",
            .content = .{ .algorithm = "m.megolm.v1.aes-sha2" },
        }}));
        const answer = try app.call(a, matrix_client.api.createRoom(app.gpa, o));
        try app.replace(&app.expected, text(answer, "room_id") orelse return error.MalformedAnswer);
    }

    // ── verification ────────────────────────────────────────────────────────

    /// Shows each verification when it has moved on, and starts the comparison
    /// when both sides are ready.
    pub fn showVerifications(app: *App, a: Allocator) !void {
        for (0..10) |_| {
            var moved = false;
            for (try app.machine.verifications(a)) |v| {
                const slot = try app.verifications.getOrPut(app.gpa, v.id);
                if (!slot.found_existing) slot.key_ptr.* = try app.gpa.dupe(u8, v.id);
                if (slot.found_existing and slot.value_ptr.* == v.state) continue;
                slot.value_ptr.* = v.state;
                moved = true;
                try app.showVerification(a, &v);
            }
            // Also when nothing moved: half of the messages of a verification
            // change nothing that a user could see.
            try app.flushQuietly(a);
            if (!moved) return;
        }
    }

    fn showVerification(app: *App, a: Allocator, v: *const matrix_crypto.Verification) !void {
        const own = std.mem.eql(u8, v.user, app.user);
        const who = try a.print("{s}{s}{s}", .{ if (own) "your device" else v.user, if (v.device != null) " " else "", v.device orelse "" });
        const name: Clean = .{ .text = who };
        switch (v.state) {
            .requested => try app.say("Asked {f} to verify. Accept it there.", .{name}),
            .asked => |q| {
                if (!q.device_known) {
                    try app.machine.trackUsers(&.{v.user});
                    try app.flushQuietly(a);
                }
                try app.say("{f} wants to verify with you: /accept or /refuse", .{name});
            },
            .ready => |ways| {
                if (!ways.sas) return app.say("{f} cannot compare emoji, and this client knows no other way: /cancel", .{name});
                // If the other side does the same now, the machine settles whose start counts.
                app.machine.startSas(app.io, app.now(), v.user, v.id) catch |err| try app.complain("verification", err);
            },
            .compare => |s| {
                try app.screen.begin();
                const w = app.screen.out;
                try w.print("* Does {f} show the same?\n", .{name});
                if (s.emoji) |emoji| for (emoji) |e| try w.print("    {s}  {s}\n", .{ e.symbol, e.description });
                if (s.decimals) |d| try w.print("    {d} {d} {d}\n", .{ d[0], d[1], d[2] });
                try w.writeAll("* /yes if all of it is the same, /no if not. Compare them in person or in a call, not in this chat.\n");
                try app.screen.end();
            },
            .done => |d| {
                switch (d.user) {
                    .verified, .signed => try app.say("Verified: {f}", .{name}),
                    .other_identity => return app.say("WARNING: {f} is the right device, but its user has other keys than the server shows here. The server may be lying.", .{name}),
                    .not_vouched, .not_signed => if (own)
                        try app.say("Verified: {f}", .{name})
                    else
                        try app.say("Verified this one device: {f}", .{name}),
                }
                if (own) {
                    try app.machine.requestMissingSecrets(app.io, app.now(), true);
                    try app.flushQuietly(a);
                    try keys.findBackup(app, a);
                }
            },
            .cancelled => |c| {
                if (std.mem.eql(u8, c.code, "m.accepted")) return app.say("That was answered on another device of yours.", .{});
                const bad = std.mem.eql(u8, c.code, "m.key_mismatch") or std.mem.eql(u8, c.code, "m.mismatched_sas");
                try app.say("{s}Not verified: {f} ({f})", .{ if (bad) "WARNING: " else "", name, Clean{ .text = c.code } });
            },
            .exchanging, .confirmed, .confirm_scan, .scanned => {},
        }
    }

    const Step = enum { accept, yes, no, cancel };

    /// `who` (a user or a device) is needed only when there are several to choose from.
    fn step(app: *App, a: Allocator, what: Step, who: []const u8) !void {
        var found: std.ArrayList(matrix_crypto.Verification) = .empty;
        for (try app.machine.verifications(a)) |v| {
            const fits = switch (what) {
                .accept => v.state == .asked,
                .yes, .no => v.state == .compare,
                .cancel => v.state != .done and v.state != .cancelled,
            };
            const named = who.len == 0 or std.mem.eql(u8, who, v.user) or std.mem.eql(u8, who, v.device orelse "");
            if (fits and named) try found.append(a, v);
        }
        if (found.items.len == 0) return app.say("Nothing to {t} now.", .{what});
        if (found.items.len > 1) {
            try app.say("Which one? Add the device:", .{});
            for (found.items) |v| try app.screen.print("    {f} {f}", .{ Clean{ .text = v.device orelse "(no answer yet)" }, Clean{ .text = v.user } });
            return;
        }
        const v = found.items[0];
        switch (what) {
            .accept => try app.machine.acceptVerification(app.io, app.now(), v.user, v.id),
            .yes => try app.machine.confirmVerification(app.io, app.now(), v.user, v.id),
            .no => try app.machine.cancelVerification(app.io, app.now(), v.user, v.id, .mismatched_sas),
            .cancel => try app.machine.cancelVerification(app.io, app.now(), v.user, v.id, .user),
        }
        return app.flush(a);
    }

    fn verify(app: *App, a: Allocator, who: []const u8) !void {
        if (who.len == 0 or std.mem.eql(u8, who, app.user)) {
            const devices = try app.machine.devices(a, app.user);
            if (devices.len < 2) return app.say("You have no other device.", .{});
            _ = try app.machine.requestVerification(app.io, app.now(), app.user, null);
            return app.flush(a);
        }
        _ = matrix_json.UserId.parse(who) catch return error.NotAUserId;
        const id = app.current orelse return app.say("Open a room you share with them first.", .{});
        try app.loadMembers(a, id);
        const known = app.rooms.get(id).?.members.get(who);
        if (known == null or known.?.membership != .join) return app.say("{f} is not in this room.", .{Clean{ .text = who }});
        _ = try app.machine.requestRoomVerification(app.io, app.now(), id, who);
        try app.flush(a);
    }

    // ── what the user types ─────────────────────────────────────────────────

    const help =
        \\  /rooms                    the rooms, with their numbers
        \\  /room N                   open a room; /more shows older messages
        \\  /dm @user:server          a new encrypted room with one person
        \\  /create NAME              a new encrypted room
        \\  /invite @user:server      into the open room
        \\  /join N                   accept an invitation; also #alias:server
        \\  /leave                    the open room
        \\  /members                  who is in it
        \\  /verify [@user:server]    compare emoji with a person, or with your own device
        \\  /accept /refuse /yes /no /cancel
        \\  /devices [@user:server]   devices and how far they are trusted
        \\  /trust @user [DEVICE]     accept changed keys, or a device that is not signed
        \\  /block @user DEVICE       send no keys to a device
        \\  /backup                   keep the keys on the server, under a recovery key
        \\  /recover                  use that recovery key on this device
        \\  /plain                    write to the open room although it is not encrypted
        \\  /logout                   end this device and delete its keys
        \\  /quit
        \\Anything else is a message. "//" at the start sends a line that begins with "/".
        \\
    ;

    pub fn typed(app: *App, a: Allocator, input: []const u8) !void {
        switch (app.asking) {
            .nothing => {},
            .page => {
                app.ask(.nothing);
                if (input.len != 0) return app.notNow();
                app.approval = .not_needed;
                app.approved = true;
                defer app.approved = false;
                return app.flush(a);
            },
            .password => {
                app.ask(.nothing);
                if (input.len == 0) return app.notNow();
                app.approval = .not_needed;
                app.forgetPassword();
                defer app.forgetPassword();
                app.password = try app.gpa.dupe(u8, input);
                return app.flush(a);
            },
            .recovery_key => {
                const secret = try a.dupe(u8, input);
                app.ask(.nothing);
                if (secret.len == 0) return;
                return keys.recover(app, a, secret);
            },
        }
        if (input.len == 0) return;
        if (!std.unicode.utf8ValidateSlice(input)) return error.NotUtf8;
        if (input[0] != '/') return app.speak(a, try a.dupe(u8, input));
        if (std.mem.startsWith(u8, input, "//")) return app.speak(a, try a.dupe(u8, input[1..]));
        if (app.screen.tty) try app.screen.print("{f}{f}", .{ Clean{ .text = app.screen.prompt }, Clean{ .text = input } });

        var words = std.mem.tokenizeScalar(u8, try a.dupe(u8, input[1..]), ' ');
        const name = words.next() orelse "";
        const rest = std.mem.trim(u8, words.rest(), " ");
        const Command = enum { help, rooms, room, more, dm, create, invite, join, leave, members, verify, accept, refuse, yes, no, cancel, devices, trust, block, backup, recover, plain, logout, quit };
        const command = std.meta.stringToEnum(Command, name) orelse return app.say("No such command: /{f}. /help lists them.", .{Clean{ .text = name }});
        switch (command) {
            .help => {
                try app.screen.begin();
                try app.screen.out.writeAll(help);
                try app.screen.end();
            },
            .rooms => try app.listRooms(a),
            .room => {
                const id = if (rest.len != 0) (try app.findRoom(rest)).id else app.current orelse return app.listRooms(a);
                try app.enter(a, try a.dupe(u8, id));
            },
            .more => {
                if (app.current == null) return app.say("Open a room first.", .{});
                const from = app.older orelse return app.say("There is nothing older.", .{});
                try app.say("Older messages:", .{});
                try app.showPage(a, try a.dupe(u8, from));
            },
            .dm => {
                _ = matrix_json.UserId.parse(rest) catch return error.NotAUserId;
                try app.create(a, try json(a, .{ .preset = "trusted_private_chat", .is_direct = true, .invite = .{rest} }));
            },
            .create => {
                if (rest.len == 0) return app.say("/create NAME", .{});
                try app.create(a, try json(a, .{ .preset = "private_chat", .name = rest }));
            },
            .invite => {
                const id = app.current orelse return app.say("Open a room first.", .{});
                _ = matrix_json.UserId.parse(rest) catch return error.NotAUserId;
                const room = app.rooms.get(id).?;
                if (room.encryption != null) switch (try visibilityOf(a, room)) {
                    .shared, .world_readable => if (!(history.give(app, a, id, rest) catch |err| blk: {
                        try app.complain("the keys of older messages", err);
                        break :blk true;
                    })) return,
                    .invited, .joined => {},
                };
                _ = try app.call(a, matrix_client.api.invite(app.gpa, id, rest));
            },
            .join => {
                const target = if (app.findRoom(rest)) |room| room.id else |err| if (std.mem.startsWith(u8, rest, "#") or std.mem.startsWith(u8, rest, "!")) rest else return err;
                const inviter = if (app.rooms.get(target)) |room| if (room.inviter) |u| try a.dupe(u8, u) else null else null;
                const answer = try app.call(a, matrix_client.api.join(app.gpa, target, &.{}));
                const joined = text(answer, "room_id") orelse return error.MalformedAnswer;
                try app.replace(&app.expected, joined);
                if (inviter) |user| {
                    app.machine.expectKeyBundle(app.now(), joined, user) catch |err| switch (err) {
                        error.InvalidRoomId, error.InvalidUserId => return, // not what a Matrix server says
                        else => return err,
                    };
                    try app.flushQuietly(a);
                    try history.take(app, a);
                }
            },
            .leave => {
                const id = app.current orelse return app.say("Open a room first.", .{});
                _ = try app.call(a, matrix_client.api.leave(app.gpa, id));
            },
            .members => {
                const id = app.current orelse return app.say("Open a room first.", .{});
                try app.loadMembers(a, id);
                const room = app.rooms.get(id).?;
                try app.screen.begin();
                for (room.members.keys(), room.members.values()) |user, m| {
                    if (m.membership != .join and m.membership != .invite) continue;
                    const identity = try app.machine.identity(user);
                    try app.screen.out.print("  {f}{s}{s}", .{ Clean{ .text = user }, if (m.membership == .invite) " (invited)" else "", if (identity != null and identity.?.verified) " verified" else "" });
                    if (m.display_name) |d| try app.screen.out.print(" \"{f}\"", .{Clean{ .text = d }});
                    try app.screen.out.writeByte('\n');
                }
                try app.screen.end();
            },
            .verify => try app.verify(a, rest),
            .accept => try app.step(a, .accept, rest),
            .yes => try app.step(a, .yes, rest),
            .no => try app.step(a, .no, rest),
            .refuse, .cancel => try app.step(a, .cancel, rest),
            .devices => try app.listDevices(a, if (rest.len == 0) app.user else rest),
            .trust, .block => {
                const user = words.next() orelse return app.say("/{t} @user:server [DEVICE]", .{command});
                const device = words.next();
                if (device) |d| {
                    try app.machine.setLocalTrust(user, d, if (command == .block) .blacklisted else .ignored);
                } else if (command == .block) {
                    return app.say("/block @user:server DEVICE", .{});
                } else {
                    const id = try app.machine.identity(user) orelse return error.UnknownUser;
                    if (id.verification_violation) try app.machine.withdrawVerification(user);
                    if (id.pin_violation) try app.machine.pin(user);
                }
                try app.say("Done.", .{});
            },
            .backup => try keys.createBackup(app, a, std.mem.eql(u8, rest, "new")),
            .recover => app.ask(.recovery_key),
            .plain => {
                const id = app.current orelse return app.say("Open a room first.", .{});
                if (app.rooms.get(id).?.encryption != null) return app.say("This room is encrypted, and stays so.", .{});
                _ = try app.remember(&app.plain, id);
                try app.say("What you write here is not encrypted, until the program ends.", .{});
            },
            .logout => {
                const b = try app.machine.backup(a);
                if ((b == null or b.?.waiting != 0) and !std.mem.eql(u8, rest, "yes"))
                    return app.say("The keys of this device are not all in a backup: other devices may be unable to read old messages. /backup first, or /logout yes", .{});
                app.client.logout(a, &app.refusal) catch |err| return app.complain("logout", err);
                app.quit = true;
                app.machine.deinit();
                app.machine.* = undefined;
                try app.store.clear();
                return app.say("Logged out. The keys of this device are deleted.", .{});
            },
            .quit => {
                app.quit = true;
                return;
            },
        }
        try app.showVerifications(a);
    }

    fn listDevices(app: *App, a: Allocator, user: []const u8) !void {
        _ = matrix_json.UserId.parse(user) catch return error.NotAUserId;
        try app.machine.trackUsers(&.{user});
        try app.flush(a);
        const list = try app.machine.devices(a, user);
        try app.screen.begin();
        const w = app.screen.out;
        if (list.len == 0) try w.writeAll("* No devices with encryption are known.\n");
        for (list) |d| {
            try w.print("  {f}", .{Clean{ .text = d.id }});
            if (d.display_name) |n| try w.print(" \"{f}\"", .{Clean{ .text = n }});
            try w.writeAll(if (d.local_trust == .blacklisted) " blocked" else if (d.verified) " verified" else if (d.cross_signed) " signed by its owner" else " NOT signed by its owner");
            if (std.mem.eql(u8, user, app.user) and std.mem.eql(u8, d.id, app.device)) try w.writeAll(" (this one)");
            // In groups of four, as other clients show it: for comparing by voice.
            try w.writeAll("\n     ");
            for (matrix_json.signing.encodeBase64(32, &d.ed25519), 0..) |c, i| {
                if (i % 4 == 0) try w.writeByte(' ');
                try w.writeByte(c);
            }
            try w.writeByte('\n');
        }
        try app.screen.end();
    }
};

/// Seconds since 1970 in local time. Somebody else's server wrote `ms`.
fn local(zone: ?*const tz.Zone, ms: i64) i64 {
    const unix = std.math.clamp(@divFloor(ms, 1000), 0, 253_402_300_799 - 86400); // 9999-12-30
    // West of Greenwich the first hours of 1970 are before it.
    return @max(0, unix + if (zone) |z| tz.offsetAt(z, unix).off else 0);
}

test "any time a server can write is a time that can be shown" {
    for ([_]?*const tz.Zone{ null, tz.find("America/New_York").?, tz.find("Pacific/Kiritimati").? }) |zone|
        for ([_]i64{ std.math.minInt(i64), -1, 0, 1000, 1_700_000_000_000, std.math.maxInt(i64) }) |ms| {
            const day: std.time.epoch.EpochDay = .{ .day = @intCast(@divFloor(local(zone, ms), 86400)) };
            try std.testing.expect(day.calculateYearDay().year <= 9999);
        };
    try std.testing.expectEqual(1_700_000_000 - 5 * 3600, local(tz.find("America/New_York").?, 1_700_000_000_000));
}

/// How the user can approve a request that was answered with 401, by one stage alone
/// (User-Interactive Authentication). An address is the server's text.
fn approvalOf(answer: Value) union(enum) { password, page: []const u8, unknown } {
    const flows = member(answer, "flows");
    if (flows != .array) return .unknown;
    var password = false;
    for (flows.array.items) |flow| {
        const stages = member(flow, "stages");
        if (stages != .array or stages.array.items.len != 1 or stages.array.items[0] != .string) continue;
        const stage = stages.array.items[0].string;
        if (std.mem.eql(u8, stage, "m.login.password")) password = true;
        if (!std.mem.eql(u8, stage, "m.oauth")) continue;
        const uri = text(member(member(answer, "params"), stage), "url") orelse continue;
        for ([_][]const u8{ "https://", "http://" }) |scheme| if (std.ascii.startsWithIgnoreCase(uri, scheme)) return .{ .page = uri };
    }
    return if (password) .password else .unknown;
}

test "what approves new keys" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const Case = struct { []const u8, std.meta.Tag(@TypeOf(approvalOf(.null))) };
    for ([_]Case{
        .{
            \\{"session":"s","flows":[{"stages":["m.login.password"]}],"params":{}}
            ,
            .password,
        },
        // The example of the specification, "OAuth authentication".
        .{
            \\{"session":"s","flows":[{"stages":["m.oauth"]}],"params":{"m.oauth":{"url":"https://example.org/account/reset-cross-signing"}}}
            ,
            .page,
        },
        .{
            \\{"flows":[{"stages":["m.login.password"]},{"stages":["m.oauth"]}],"params":{"m.oauth":{"url":"https://example.org/"}}}
            ,
            .page,
        },
        .{
            \\{"flows":[{"stages":["m.login.password"]},{"stages":["m.oauth"]}],"params":{"m.oauth":{"url":"file:///etc/passwd"}}}
            ,
            .password,
        },
        .{
            \\{"flows":[{"stages":["m.oauth"]}]}
            ,
            .unknown,
        },
        .{
            \\{"flows":[{"stages":["m.login.password","m.login.terms"]},{"stages":[]},{"stages":[1]},{},7]}
            ,
            .unknown,
        },
        .{
            \\{"errcode":"M_FORBIDDEN"}
            ,
            .unknown,
        },
    }) |case| try std.testing.expectEqual(case[1], std.meta.activeTag(approvalOf(try matrix_json.parse(arena.allocator(), case[0], .{}))));
}

test "a name is cut between characters" {
    try std.testing.expectEqual(3, utf8Cut("abc", 5));
    try std.testing.expectEqual(1, utf8Cut("až", 2));
}

// ── JSON ────────────────────────────────────────────────────────────────────

/// `x` as a `Value`.
pub fn json(a: Allocator, x: anytype) !Value {
    const bytes = try std.json.Stringify.valueAlloc(a, x, .{ .emit_null_optional_fields = false });
    return matrix_json.parse(a, bytes, .{});
}

pub fn member(v: Value, name: []const u8) Value {
    return if (v == .object) v.object.get(name) orelse .null else .null;
}

pub fn text(v: Value, name: []const u8) ?[]const u8 {
    const found = member(v, name);
    return if (found == .string) found.string else null;
}

fn number64(v: Value, name: []const u8) ?i64 {
    const found = member(v, name);
    return if (found == .integer) found.integer else null;
}

fn utf8Cut(s: []const u8, max: usize) usize {
    if (s.len <= max) return s.len;
    var n = max;
    while (n != 0 and s[n] & 0xc0 == 0x80) n -= 1;
    return n;
}
