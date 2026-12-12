// SPDX-License-Identifier: MIT

//! What the client knows about its rooms, built up from `/sync` responses:
//! membership, current state, members, names, unread counts. Messages are not
//! kept; they are in the response.
//!
//! The homeserver is trusted with the state (a client does not resolve it),
//! with one exception: a room that was encrypted stays so.

const std = @import("std");
const matrix_json = @import("matrix-json");
const sync = @import("sync.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Event = sync.Event;

pub const Membership = enum { joined, invited, knocked, left };

pub const Member = struct {
    membership: enum { join, invite, knock, leave, ban },
    /// As the user chose it: any text, also another member's name. Show
    /// `Room.writeMemberName` instead.
    display_name: ?[]const u8 = null,
    avatar_url: ?[]const u8 = null,
    /// `display_name` as it is compared with others (`fold`).
    folded: ?[]const u8 = null,

    fn present(m: Member) bool {
        return m.membership == .join or m.membership == .invite;
    }
};

const StateKey = struct {
    kind: []const u8,
    key: []const u8,

    const Context = struct {
        pub fn hash(_: Context, k: StateKey) u64 {
            var h: std.hash.Wyhash = .init(k.kind.len);
            h.update(k.kind);
            h.update(k.key);
            return h.final();
        }
        pub fn eql(_: Context, a: StateKey, b: StateKey) bool {
            return std.mem.eql(u8, a.kind, b.kind) and std.mem.eql(u8, a.key, b.key);
        }
    };
};

pub const Room = struct {
    gpa: Allocator,
    id: []const u8,
    membership: Membership,
    /// User ID → member. Those who left stay, so that their messages keep a name.
    members: std.StringArrayHashMapUnmanaged(Member) = .empty,
    /// Algorithm of `m.room.encryption`. Once set it never becomes null: a
    /// message for this room must not be sent in clear whatever the server says
    /// later. Empty: encrypted with an algorithm the event did not name. An
    /// invitation does not set it.
    encryption: ?[]const u8 = null,
    name: ?[]const u8 = null,
    canonical_alias: ?[]const u8 = null,
    highlights: u64 = 0,
    notifications: u64 = 0,
    /// Where `api.messages` goes back from.
    prev_batch: ?[]const u8 = null,

    joined_count: ?u64 = null,
    invited_count: ?u64 = null,
    heroes: ?[]const []const u8 = null,
    /// Content of the current state events, as JSON text.
    state: std.HashMapUnmanaged(StateKey, []const u8, StateKey.Context, std.hash_map.default_max_load_percentage) = .empty,
    /// Folded display name → how many present members use it.
    names: std.StringHashMapUnmanaged(usize) = .empty,

    /// Content of a state event other than `m.room.member`, or null (also for
    /// content that was not valid JSON text to begin with).
    pub fn stateContent(r: *const Room, arena: Allocator, kind: []const u8, state_key: []const u8) Allocator.Error!?Value {
        const text = r.state.get(.{ .kind = kind, .key = state_key }) orelse return null;
        return matrix_json.parse(arena, text, .{}) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => null,
        };
    }

    /// The member's name to show: the display name, with the user ID when
    /// another present member's name differs only in case, white space or
    /// invisible characters, or when it has an `@` in it. Letters that look alike
    /// (Latin and Cyrillic `a`) are not told apart. The text may hold any
    /// character, control characters included.
    pub fn writeMemberName(r: *const Room, w: *std.Io.Writer, user_id: []const u8) std.Io.Writer.Error!void {
        const member = r.members.get(user_id) orelse return w.writeAll(user_id);
        const name = member.display_name orelse return w.writeAll(user_id);
        const others = (r.names.get(member.folded.?) orelse 0) - @intFromBool(member.present());
        if (others != 0 or std.mem.findScalar(u8, name, '@') != null) return w.print("{s} ({s})", .{ name, user_id });
        return w.writeAll(name);
    }

    pub const Naming = union(enum) {
        /// Chosen by the room, as a name or an alias.
        given: []const u8,
        /// Named after other members: user IDs, and how many more there are.
        members: People,
        /// Nobody else is in it; these were.
        empty: People,

        pub const People = struct { heroes: []const []const u8, others: u64 };
    };

    const max_heroes = 5;

    /// What to call the room, for an application that puts it in its own words.
    /// `buf` holds user IDs for a server that names no heroes.
    pub fn naming(r: *const Room, own_user_id: []const u8, buf: *[max_heroes][]const u8) Naming {
        if (r.name) |n| return .{ .given = n };
        if (r.canonical_alias) |a| return .{ .given = a };
        var joined: u64 = 0;
        var invited: u64 = 0;
        var n: usize = 0;
        for (r.members.keys(), r.members.values()) |user_id, m| {
            if (m.membership == .join) joined += 1;
            if (m.membership == .invite) invited += 1;
            if (r.heroes == null and n < buf.len and m.present() and !std.mem.eql(u8, user_id, own_user_id)) {
                buf[n] = user_id;
                n += 1;
            }
        }
        const total = (r.joined_count orelse joined) +| (r.invited_count orelse invited);
        // The user counts as one of them.
        const rest = total -| 1;
        const heroes = r.heroes orelse buf[0..n];
        const people: Naming.People = .{ .heroes = heroes, .others = rest -| heroes.len };
        return if (rest == 0) .{ .empty = people } else .{ .members = people };
    }

    /// The room's name in English: "Alice, Bob and 3 others", "Empty room (was Alice)".
    pub fn writeName(r: *const Room, w: *std.Io.Writer, own_user_id: []const u8) std.Io.Writer.Error!void {
        var buf: [max_heroes][]const u8 = undefined;
        switch (r.naming(own_user_id, &buf)) {
            .given => |text| try w.writeAll(text),
            .members => |people| try r.writePeople(w, people),
            .empty => |people| {
                try w.writeAll("Empty room");
                if (people.heroes.len == 0) return;
                try w.writeAll(" (was ");
                try r.writePeople(w, people);
                try w.writeByte(')');
            },
        }
    }

    fn writePeople(r: *const Room, w: *std.Io.Writer, people: Naming.People) std.Io.Writer.Error!void {
        const n = people.heroes.len;
        for (people.heroes, 0..) |user_id, i| {
            if (i != 0) try w.writeAll(if (i + 1 == n and people.others == 0) " and " else ", ");
            try r.writeMemberName(w, user_id);
        }
        if (people.others == 0) return;
        if (n != 0) try w.writeAll(" and ");
        try w.print("{d} {s}{s}", .{ people.others, if (n == 0) "member" else "other", if (people.others == 1) "" else "s" });
    }

    // ── updates ─────────────────────────────────────────────────────────────

    fn deinit(r: *Room) void {
        r.clearState();
        r.members.deinit(r.gpa);
        r.state.deinit(r.gpa);
        r.names.deinit(r.gpa);
        if (r.encryption) |e| r.gpa.free(e);
        if (r.prev_batch) |p| r.gpa.free(p);
        r.gpa.free(r.id);
        r.* = undefined;
    }

    /// Everything but `encryption`.
    fn clearState(r: *Room) void {
        for (r.members.keys(), r.members.values()) |user_id, m| {
            r.freeMember(m);
            r.gpa.free(user_id);
        }
        r.members.clearRetainingCapacity();
        var names = r.names.keyIterator();
        while (names.next()) |n| r.gpa.free(n.*);
        r.names.clearRetainingCapacity();
        var state = r.state.iterator();
        while (state.next()) |e| {
            r.gpa.free(e.key_ptr.kind);
            r.gpa.free(e.key_ptr.key);
            r.gpa.free(e.value_ptr.*);
        }
        r.state.clearRetainingCapacity();
        r.setText(&r.name, null) catch unreachable;
        r.setText(&r.canonical_alias, null) catch unreachable;
        if (r.heroes) |h| r.freeList(h);
        r.heroes = null;
        r.joined_count = null;
        r.invited_count = null;
        r.highlights = 0;
        r.notifications = 0;
    }

    fn freeMember(r: *Room, m: Member) void {
        if (m.display_name) |t| r.gpa.free(t);
        if (m.avatar_url) |t| r.gpa.free(t);
        if (m.folded) |t| r.gpa.free(t);
    }

    fn freeList(r: *Room, list: []const []const u8) void {
        for (list) |t| r.gpa.free(t);
        r.gpa.free(list);
    }

    fn setText(r: *Room, slot: *?[]const u8, text: ?[]const u8) Allocator.Error!void {
        const new = if (text) |t| try r.gpa.dupe(u8, t) else null;
        if (slot.*) |old| r.gpa.free(old);
        slot.* = new;
    }

    /// A preview and a real room do not mix: one is hearsay, the other complete.
    fn enter(r: *Room, next: Membership) void {
        const was_preview = r.membership == .invited or r.membership == .knocked;
        const is_preview = next == .invited or next == .knocked;
        if (was_preview or is_preview) r.clearState();
        r.membership = next;
    }

    fn update(r: *Room, next: Membership, u: sync.Room, own_user_id: []const u8) Allocator.Error!void {
        r.enter(next);
        for (u.state) |e| try r.apply(e);
        if (u.state_after) |events| {
            for (events) |e| try r.apply(e);
        } else for (u.timeline.events) |e| try r.apply(e);
        if (u.summary.heroes) |heroes| try r.setHeroes(heroes, own_user_id);
        if (u.summary.joined) |n| r.joined_count = n;
        if (u.summary.invited) |n| r.invited_count = n;
        if (u.unread.highlights) |n| r.highlights = n;
        if (u.unread.notifications) |n| r.notifications = n;
        // After a gap the older token no longer leads to the missing events.
        if (u.timeline.prev_batch) |token| {
            if (r.prev_batch == null or u.timeline.limited) try r.setText(&r.prev_batch, token);
        }
    }

    fn preview(r: *Room, next: Membership, events: []const Event) Allocator.Error!void {
        r.enter(next);
        for (events) |e| try r.apply(e);
    }

    /// Sets one piece of state. Doing it twice changes nothing.
    fn apply(r: *Room, e: Event) Allocator.Error!void {
        const key = e.state_key orelse return;
        if (std.mem.eql(u8, e.kind, "m.room.member")) return r.applyMember(key, e);
        if (key.len == 0) {
            if (std.mem.eql(u8, e.kind, "m.room.encryption")) {
                const algorithm = e.text("algorithm") orelse "";
                const preview_only = r.membership == .invited or r.membership == .knocked;
                if (!preview_only and (algorithm.len != 0 or r.encryption == null)) try r.setText(&r.encryption, algorithm);
            } else if (std.mem.eql(u8, e.kind, "m.room.name")) {
                const name = e.text("name") orelse "";
                try r.setText(&r.name, if (name.len == 0) null else name);
            } else if (std.mem.eql(u8, e.kind, "m.room.canonical_alias")) {
                const alias = e.text("alias") orelse "";
                const valid = if (matrix_json.RoomAlias.parse(alias)) |_| true else |_| false;
                try r.setText(&r.canonical_alias, if (valid) alias else null);
            }
        }
        const text = try std.json.Stringify.valueAlloc(r.gpa, e.content, .{});
        errdefer r.gpa.free(text);
        const slot = try r.state.getOrPut(r.gpa, .{ .kind = e.kind, .key = key });
        if (slot.found_existing) {
            r.gpa.free(slot.value_ptr.*);
        } else {
            errdefer r.state.removeByPtr(slot.key_ptr);
            const kind = try r.gpa.dupe(u8, e.kind);
            errdefer r.gpa.free(kind);
            slot.key_ptr.* = .{ .kind = kind, .key = try r.gpa.dupe(u8, key) };
        }
        slot.value_ptr.* = text;
    }

    fn applyMember(r: *Room, user_id: []const u8, e: Event) Allocator.Error!void {
        _ = matrix_json.UserId.parse(user_id) catch return;
        const T = @FieldType(Member, "membership");
        var new: Member = .{ .membership = std.meta.stringToEnum(T, e.text("membership") orelse return) orelse return };
        {
            errdefer r.freeMember(new);
            if (e.text("displayname")) |t| {
                const folded = try fold(r.gpa, t);
                if (folded.len == 0) {
                    r.gpa.free(folded);
                } else {
                    new.folded = folded;
                    new.display_name = try r.gpa.dupe(u8, t);
                }
            }
            if (e.text("avatar_url")) |t| if (t.len != 0) {
                new.avatar_url = try r.gpa.dupe(u8, t);
            };
            try r.members.ensureUnusedCapacity(r.gpa, 1);
            if (new.present()) if (new.folded) |name| try r.countName(name);
        }
        const slot = r.members.getOrPutAssumeCapacity(user_id);
        if (slot.found_existing) {
            const old = slot.value_ptr.*;
            if (old.present()) if (old.folded) |name| r.uncountName(name);
            r.freeMember(old);
        } else {
            slot.key_ptr.* = r.gpa.dupe(u8, user_id) catch |err| {
                r.members.swapRemoveAt(slot.index);
                if (new.present()) if (new.folded) |name| r.uncountName(name);
                r.freeMember(new);
                return err;
            };
        }
        slot.value_ptr.* = new;
    }

    fn countName(r: *Room, name: []const u8) Allocator.Error!void {
        const slot = try r.names.getOrPut(r.gpa, name);
        if (!slot.found_existing) {
            slot.key_ptr.* = r.gpa.dupe(u8, name) catch |err| {
                r.names.removeByPtr(slot.key_ptr);
                return err;
            };
            slot.value_ptr.* = 0;
        }
        slot.value_ptr.* += 1;
    }

    fn uncountName(r: *Room, name: []const u8) void {
        const slot = r.names.getEntry(name).?;
        slot.value_ptr.* -= 1;
        if (slot.value_ptr.* != 0) return;
        const key = slot.key_ptr.*;
        r.names.removeByPtr(slot.key_ptr);
        r.gpa.free(key);
    }

    fn setHeroes(r: *Room, heroes: []const []const u8, own_user_id: []const u8) Allocator.Error!void {
        var out: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (out.items) |t| r.gpa.free(t);
            out.deinit(r.gpa);
        }
        for (heroes) |h| {
            if (out.items.len == max_heroes) break;
            if (std.mem.eql(u8, h, own_user_id)) continue;
            try out.ensureUnusedCapacity(r.gpa, 1);
            out.appendAssumeCapacity(try r.gpa.dupe(u8, h));
        }
        const list = try out.toOwnedSlice(r.gpa);
        if (r.heroes) |old| r.freeList(old);
        r.heroes = list;
    }
};

/// Case (ASCII), white space and characters nobody sees do not make a name a
/// different one.
fn fold(gpa: Allocator, name: []const u8) Allocator.Error![]const u8 {
    const view = std.unicode.Utf8View.init(name) catch return gpa.dupe(u8, name);
    var out: std.ArrayList(u8) = try .initCapacity(gpa, name.len);
    errdefer out.deinit(gpa);
    var it = view.iterator();
    while (it.nextCodepointSlice()) |slice| switch (std.unicode.utf8Decode(slice) catch unreachable) {
        0...0x20, 0x7f...0xa0, 0xad, 0x61c, 0x1680, 0x180e, 0x2000...0x200f, 0x2028...0x202f, 0x205f...0x206f, 0x3000, 0xfeff, 0xe0000...0xe007f => {},
        else => out.appendSliceAssumeCapacity(slice),
    };
    _ = std.ascii.lowerString(out.items, out.items);
    return out.toOwnedSlice(gpa);
}

/// The rooms of one account. One task at a time; what `get` gives, and what it
/// points to, is good until the next `apply` or `forget`.
///
/// Begin with an empty one and no `since`: continuing from a stored `next_batch`
/// would leave out everything known before, encryption included.
pub const Rooms = struct {
    gpa: Allocator,
    own_user_id: []const u8,
    /// Room ID → room, in the order they came.
    map: std.StringArrayHashMapUnmanaged(*Room) = .empty,
    /// `next_batch` of the last response applied: the `since` of the next request.
    next_batch: ?[]const u8 = null,

    pub fn init(gpa: Allocator, own_user_id: []const u8) Allocator.Error!Rooms {
        return .{ .gpa = gpa, .own_user_id = try gpa.dupe(u8, own_user_id) };
    }

    pub fn deinit(s: *Rooms) void {
        for (s.map.values()) |r| {
            r.deinit();
            s.gpa.destroy(r);
        }
        s.map.deinit(s.gpa);
        if (s.next_batch) |t| s.gpa.free(t);
        s.gpa.free(s.own_user_id);
        s.* = undefined;
    }

    pub fn get(s: *const Rooms, room_id: []const u8) ?*const Room {
        return s.map.get(room_id);
    }

    /// Drops a room that was left (`api.forget` tells the server); rooms are
    /// never dropped otherwise.
    pub fn forget(s: *Rooms, room_id: []const u8) void {
        const r = (s.map.fetchOrderedRemove(room_id) orelse return).value;
        r.deinit();
        s.gpa.destroy(r);
    }

    /// Takes in a response. `next_batch` moves only when all of it was taken
    /// in, and a response may be applied again after a failure.
    pub fn apply(s: *Rooms, response: sync.Response) Allocator.Error!void {
        const token = try s.gpa.dupe(u8, response.next_batch);
        errdefer s.gpa.free(token);
        for (response.left) |u| try (try s.room(u.room_id, .left)).update(.left, u, s.own_user_id);
        for (response.invited) |u| try (try s.room(u.room_id, .invited)).preview(.invited, u.state);
        for (response.knocked) |u| try (try s.room(u.room_id, .knocked)).preview(.knocked, u.state);
        for (response.joined) |u| try (try s.room(u.room_id, .joined)).update(.joined, u, s.own_user_id);
        if (s.next_batch) |old| s.gpa.free(old);
        s.next_batch = token;
    }

    fn room(s: *Rooms, room_id: []const u8, membership: Membership) Allocator.Error!*Room {
        if (s.map.get(room_id)) |r| return r;
        try s.map.ensureUnusedCapacity(s.gpa, 1);
        const r = try s.gpa.create(Room);
        errdefer s.gpa.destroy(r);
        r.* = .{ .gpa = s.gpa, .id = try s.gpa.dupe(u8, room_id), .membership = membership };
        s.map.putAssumeCapacityNoClobber(r.id, r);
        return r;
    }
};
