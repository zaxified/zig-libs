// SPDX-License-Identifier: MIT

//! What the client knows about its rooms, built up from `/sync` responses:
//! membership, current state, members, names, unread counts. Messages are not
//! kept; they are in the response.
//!
//! The homeserver is trusted with the state (a client does not resolve it),
//! with one exception: a room that was encrypted stays so.

const std = @import("std");
const keyedhash = @import("keyedhash");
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

    /// Keyed: event types and state keys are what the server, and through it
    /// any member, chooses.
    const Context = struct {
        key: keyedhash.Key,

        pub fn hash(self: Context, k: StateKey) u64 {
            var h = self.key.hasher();
            const len: u64 = k.kind.len;
            h.update(std.mem.asBytes(&len));
            h.update(k.kind);
            h.update(k.key);
            return h.finalInt();
        }
        pub fn eql(_: Context, a: StateKey, b: StateKey) bool {
            keyedhash.countCompare();
            return std.mem.eql(u8, a.kind, b.kind) and std.mem.eql(u8, a.key, b.key);
        }
    };
};

pub const Room = struct {
    gpa: Allocator,
    id: []const u8,
    membership: Membership,
    /// User ID → member. Those who left stay, so that their messages keep a name.
    members: keyedhash.StringArrayMap(Member) = .empty,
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

    /// Who invited our user, while `membership` is `.invited`: gone once the user
    /// has joined. Null when the invitation does not say it.
    inviter: ?[]const u8 = null,

    joined_count: ?u64 = null,
    invited_count: ?u64 = null,
    heroes: ?[]const []const u8 = null,
    /// Content of the current state events, as JSON text.
    state: std.HashMap(StateKey, []const u8, StateKey.Context, std.hash_map.default_max_load_percentage),
    /// Folded display name → how many present members use it.
    names: keyedhash.StringMap(usize) = .empty,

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
    /// `buf` holds user IDs for a server that names no heroes (those who left,
    /// for a room nobody else is in).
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
        // Alone, and the server named no heroes: those who were here, as the
        // example "Empty Room (was Alice)" has it.
        if (rest == 0 and r.heroes == null and n == 0) {
            for (r.members.keys(), r.members.values()) |user_id, m| {
                if (n == buf.len) break;
                if ((m.membership != .leave and m.membership != .ban) or std.mem.eql(u8, user_id, own_user_id)) continue;
                buf[n] = user_id;
                n += 1;
            }
        }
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

    // ── snapshot ────────────────────────────────────────────────────────────

    fn encode(r: *const Room, e: *Enc, gpa: Allocator) (Allocator.Error || std.Io.Writer.Error)!void {
        try e.str(r.id);
        try e.byte(@backingInt(r.membership));
        try e.optStr(r.encryption);
        try e.optStr(r.name);
        try e.optStr(r.canonical_alias);
        try e.varint(r.highlights);
        try e.varint(r.notifications);
        try e.optStr(r.prev_batch);
        try e.optVarint(r.joined_count);
        try e.optVarint(r.invited_count);
        if (r.membership == .invited) try e.optStr(r.inviter);
        try e.byte(@intFromBool(r.heroes != null));
        if (r.heroes) |heroes| {
            try e.varint(heroes.len);
            for (heroes) |h| try e.str(h);
        }
        try e.varint(r.members.count());
        for (r.members.keys(), r.members.values()) |user_id, m| {
            try e.str(user_id);
            try e.byte(@backingInt(m.membership));
            try e.optStr(m.display_name);
            try e.optStr(m.avatar_url);
        }
        // The hash map's order depends on its history; the file's must not.
        const Entry = struct { key: StateKey, content: []const u8 };
        const entries = try gpa.alloc(Entry, r.state.count());
        defer gpa.free(entries);
        var it = r.state.iterator();
        for (entries) |*slot| {
            const kv = it.next().?;
            slot.* = .{ .key = kv.key_ptr.*, .content = kv.value_ptr.* };
        }
        std.mem.sort(Entry, entries, {}, struct {
            fn less(_: void, a: Entry, b: Entry) bool {
                return switch (std.mem.order(u8, a.key.kind, b.key.kind)) {
                    .lt => true,
                    .gt => false,
                    .eq => std.mem.order(u8, a.key.key, b.key.key) == .lt,
                };
            }
        }.less);
        try e.varint(entries.len);
        for (entries) |entry| {
            try e.str(entry.key.kind);
            try e.str(entry.key.key);
            try e.str(entry.content);
        }
    }

    /// Reads what `encode` wrote into this fresh room. What cannot have come
    /// from `apply` is refused.
    fn decode(r: *Room, d: *Dec, own_user_id: []const u8) RestoreError!void {
        r.membership = std.enums.fromInt(Membership, try d.byte()) orelse return error.Corrupt;
        if (try d.optStr()) |t| try r.setText(&r.encryption, t);
        if (try d.optStr()) |t| {
            if (t.len == 0) return error.Corrupt;
            try r.setText(&r.name, t);
        }
        if (try d.optStr()) |t| {
            _ = matrix_json.RoomAlias.parse(t) catch return error.Corrupt;
            try r.setText(&r.canonical_alias, t);
        }
        r.highlights = try d.varint();
        r.notifications = try d.varint();
        if (try d.optStr()) |t| try r.setText(&r.prev_batch, t);
        r.joined_count = try d.optVarint();
        r.invited_count = try d.optVarint();
        if (r.membership == .invited and d.version >= 2) if (try d.optStr()) |t| {
            _ = matrix_json.UserId.parse(t) catch return error.Corrupt;
            try r.setText(&r.inviter, t);
        };
        if (try d.flag()) {
            const n = try d.count(1);
            if (n > max_heroes) return error.Corrupt;
            var list: [max_heroes][]const u8 = undefined;
            for (list[0..n]) |*h| {
                h.* = try d.str();
                if (std.mem.eql(u8, h.*, own_user_id)) return error.Corrupt;
            }
            try r.setHeroes(list[0..n], own_user_id);
        }
        for (0..try d.count(member_min)) |_| try r.decodeMember(d);
        for (0..try d.count(state_min)) |_| try r.decodeState(d);
        // The one field whose loss costs confidentiality: a room whose state
        // says it is encrypted, and which is no preview, was marked so by `apply`.
        const preview_only = r.membership == .invited or r.membership == .knocked;
        if (!preview_only and r.encryption == null and r.state.contains(.{ .kind = "m.room.encryption", .key = "" })) return error.Corrupt;
    }

    fn decodeMember(r: *Room, d: *Dec) RestoreError!void {
        const user_id = try d.str();
        _ = matrix_json.UserId.parse(user_id) catch return error.Corrupt;
        const T = @FieldType(Member, "membership");
        var m: Member = .{ .membership = std.enums.fromInt(T, try d.byte()) orelse return error.Corrupt };
        const name = try d.optStr();
        const avatar = try d.optStr();
        // Text from `apply` is valid UTF-8 (it came out of JSON).
        if (name) |t| if (!std.unicode.utf8ValidateSlice(t)) return error.Corrupt;
        if (r.members.contains(user_id)) return error.Corrupt;
        errdefer r.freeMember(m);
        if (name) |t| {
            // `applyMember` keeps no name that folds to nothing.
            const folded = try fold(r.gpa, t);
            if (folded.len == 0) {
                r.gpa.free(folded);
                return error.Corrupt;
            }
            m.folded = folded;
            m.display_name = try r.gpa.dupe(u8, t);
        }
        if (avatar) |t| {
            if (t.len == 0) return error.Corrupt;
            m.avatar_url = try r.gpa.dupe(u8, t);
        }
        try r.members.ensureUnusedCapacity(r.gpa, 1);
        const key = try r.gpa.dupe(u8, user_id);
        errdefer r.gpa.free(key);
        if (m.present()) if (m.folded) |n| try r.countName(n);
        r.members.putAssumeCapacityNoClobber(key, m);
    }

    fn decodeState(r: *Room, d: *Dec) RestoreError!void {
        const kind = try d.str();
        const key = try d.str();
        const content = try d.str();
        // `apply` keeps members apart.
        if (std.mem.eql(u8, kind, "m.room.member")) return error.Corrupt;
        if (r.state.contains(.{ .kind = kind, .key = key })) return error.Corrupt;
        try r.state.ensureUnusedCapacity(1);
        const k = try r.gpa.dupe(u8, kind);
        errdefer r.gpa.free(k);
        const kk = try r.gpa.dupe(u8, key);
        errdefer r.gpa.free(kk);
        const c = try r.gpa.dupe(u8, content);
        r.state.putAssumeCapacityNoClobber(.{ .kind = k, .key = kk }, c);
    }

    // ── updates ─────────────────────────────────────────────────────────────

    fn deinit(r: *Room) void {
        r.clearState();
        r.members.deinit(r.gpa);
        r.state.deinit();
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
        r.setText(&r.inviter, null) catch unreachable;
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
        r.highlights = u.unread.highlights;
        r.notifications = u.unread.notifications;
        // After a gap the older token no longer leads to the missing events.
        if (u.timeline.prev_batch) |token| {
            if (r.prev_batch == null or u.timeline.limited) try r.setText(&r.prev_batch, token);
        }
    }

    fn preview(r: *Room, next: Membership, events: []const Event, own_user_id: []const u8) Allocator.Error!void {
        r.enter(next);
        for (events) |e| {
            try r.apply(e);
            if (next != .invited or !std.mem.eql(u8, e.kind, "m.room.member") or !std.mem.eql(u8, e.state_key orelse "", own_user_id)) continue;
            const sender = e.sender orelse continue;
            if (!std.mem.eql(u8, e.text("membership") orelse "", "invite")) continue;
            if (matrix_json.UserId.parse(sender)) |_| try r.setText(&r.inviter, sender) else |_| {}
        }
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
        const slot = try r.state.getOrPut(.{ .kind = e.kind, .key = key });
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
                r.names.map.removeByPtr(slot.key_ptr);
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
        r.names.map.removeByPtr(slot.key_ptr);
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

// ── snapshot format ─────────────────────────────────────────────────────────

/// A snapshot is `magic`, a version byte, the body and the CRC-32 (IEEE, little
/// endian) of everything before it. The body is length-prefixed throughout:
/// text as a LEB128 length and the bytes, a number as LEB128, a flag as one
/// byte of 0 or 1, an optional text or number as a flag and then the value.
///
/// Why this and not the pickle of `olm`/`megolm`: a pickle is a fixed-size
/// record of secrets, sealed with a key; rooms are variable and hold no secret
/// the server did not give, so lengths and a checksum (against a torn write)
/// are what is needed. Why not JSON (`jsontext`): the state is already text
/// that would have to be escaped twice, and a reader of a bounded binary
/// format needs no depth limit.
const snapshot_magic = "MXRS";
/// Version 1 does not say who invited the user.
const snapshot_version: u8 = 2;
/// Least bytes of a member and of a state event in a snapshot, so that a
/// count cannot promise more than the bytes left can hold.
const member_min = 4;
const state_min = 3;
const room_min = 12;

pub const RestoreError = Allocator.Error || error{
    /// Not a snapshot, damaged, or saying what `apply` never makes.
    Corrupt,
    /// A snapshot of a version this code does not read.
    UnsupportedVersion,
    /// A snapshot of another account.
    WrongAccount,
};

const Enc = struct {
    w: *std.Io.Writer,
    crc: std.hash.Crc32 = .init(),

    fn raw(e: *Enc, bytes: []const u8) std.Io.Writer.Error!void {
        e.crc.update(bytes);
        try e.w.writeAll(bytes);
    }

    fn byte(e: *Enc, b: u8) std.Io.Writer.Error!void {
        try e.raw(&.{b});
    }

    fn varint(e: *Enc, value: u64) std.Io.Writer.Error!void {
        var v = value;
        var buf: [10]u8 = undefined;
        var n: usize = 0;
        while (v >= 0x80) : (n += 1) {
            buf[n] = @as(u8, @truncate(v)) | 0x80;
            v >>= 7;
        }
        buf[n] = @intCast(v);
        try e.raw(buf[0 .. n + 1]);
    }

    fn str(e: *Enc, text: []const u8) std.Io.Writer.Error!void {
        try e.varint(text.len);
        try e.raw(text);
    }

    fn optStr(e: *Enc, text: ?[]const u8) std.Io.Writer.Error!void {
        try e.byte(@intFromBool(text != null));
        if (text) |t| try e.str(t);
    }

    fn optVarint(e: *Enc, v: ?u64) std.Io.Writer.Error!void {
        try e.byte(@intFromBool(v != null));
        if (v) |n| try e.varint(n);
    }
};

const Dec = struct {
    bytes: []const u8,
    pos: usize = 0,
    version: u8,

    fn left(d: *const Dec) usize {
        return d.bytes.len - d.pos;
    }

    fn take(d: *Dec, n: u64) error{Corrupt}![]const u8 {
        if (n > d.left()) return error.Corrupt;
        const out = d.bytes[d.pos..][0..@intCast(n)];
        d.pos += out.len;
        return out;
    }

    fn byte(d: *Dec) error{Corrupt}!u8 {
        return (try d.take(1))[0];
    }

    fn flag(d: *Dec) error{Corrupt}!bool {
        return switch (try d.byte()) {
            0 => false,
            1 => true,
            else => error.Corrupt,
        };
    }

    /// The shortest LEB128 form only, at most 64 bits.
    fn varint(d: *Dec) error{Corrupt}!u64 {
        var v: u64 = 0;
        for (0..10) |i| {
            const b = try d.byte();
            if (i == 9 and b > 1) return error.Corrupt;
            v |= @as(u64, b & 0x7f) << @intCast(7 * i);
            if (b & 0x80 == 0) {
                if (b == 0 and i != 0) return error.Corrupt;
                return v;
            }
        }
        return error.Corrupt;
    }

    /// An element count, which `min_each` bytes per element must be able to
    /// back.
    fn count(d: *Dec, min_each: usize) error{Corrupt}!usize {
        const n = try d.varint();
        if (n > d.left() / min_each) return error.Corrupt;
        return @intCast(n);
    }

    fn str(d: *Dec) error{Corrupt}![]const u8 {
        return d.take(try d.varint());
    }

    fn optStr(d: *Dec) error{Corrupt}!?[]const u8 {
        return if (try d.flag()) try d.str() else null;
    }

    fn optVarint(d: *Dec) error{Corrupt}!?u64 {
        return if (try d.flag()) try d.varint() else null;
    }
};

/// The rooms of one account. One task at a time; what `get` gives, and what it
/// points to, is good until the next `apply` or `forget`.
///
/// Begin with an empty one and no `since`, or with `restore`: continuing from a
/// `next_batch` without the rooms it belongs to would leave out everything
/// known before, encryption included.
pub const Rooms = struct {
    gpa: Allocator,
    own_user_id: []const u8,
    /// Room ID → room, in the order they came.
    map: keyedhash.StringArrayMap(*Room) = .empty,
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

    /// Writes everything known, `next_batch` included, so that `restore` brings
    /// it back after a restart. The same rooms give the same bytes. The file
    /// holds what the homeserver said and no secret, but it is the only record
    /// that a room is encrypted once the room is left and rejoined: keep it
    /// where only this user writes.
    pub fn snapshot(s: *const Rooms, w: *std.Io.Writer) (Allocator.Error || std.Io.Writer.Error)!void {
        var e: Enc = .{ .w = w };
        try e.raw(snapshot_magic);
        try e.byte(snapshot_version);
        try e.str(s.own_user_id);
        try e.optStr(s.next_batch);
        try e.varint(s.map.count());
        for (s.map.values()) |r| try r.encode(&e, s.gpa);
        var crc: [4]u8 = undefined;
        std.mem.writeInt(u32, &crc, e.crc.final(), .little);
        try w.writeAll(&crc);
    }

    /// Reads a snapshot of this account's rooms. The bytes are not trusted:
    /// a damaged or invented file is `error.Corrupt`, never a trap, and what
    /// is allocated is proportional to its length. `next_batch` is the one
    /// the snapshot was made with.
    pub fn restore(gpa: Allocator, own_user_id: []const u8, bytes: []const u8) RestoreError!Rooms {
        const head = snapshot_magic.len + 1;
        if (bytes.len < head + 4 or !std.mem.eql(u8, bytes[0..snapshot_magic.len], snapshot_magic)) return error.Corrupt;
        const version = bytes[snapshot_magic.len];
        if (version == 0 or version > snapshot_version) return error.UnsupportedVersion;
        const body = bytes[0 .. bytes.len - 4];
        if (std.hash.Crc32.hash(body) != std.mem.readInt(u32, bytes[body.len..][0..4], .little)) return error.Corrupt;
        var d: Dec = .{ .bytes = body, .pos = head, .version = version };
        if (!std.mem.eql(u8, try d.str(), own_user_id)) return error.WrongAccount;
        var s: Rooms = try .init(gpa, own_user_id);
        errdefer s.deinit();
        if (try d.optStr()) |t| s.next_batch = try gpa.dupe(u8, t);
        for (0..try d.count(room_min)) |_| {
            const id = try d.str();
            _ = matrix_json.RoomId.parse(id) catch return error.Corrupt;
            if (s.map.contains(id)) return error.Corrupt;
            try (try s.room(id, .left)).decode(&d, own_user_id);
        }
        if (d.left() != 0) return error.Corrupt;
        return s;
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
        for (response.invited) |u| try (try s.room(u.room_id, .invited)).preview(.invited, u.state, s.own_user_id);
        for (response.knocked) |u| try (try s.room(u.room_id, .knocked)).preview(.knocked, u.state, s.own_user_id);
        for (response.joined) |u| try (try s.room(u.room_id, .joined)).update(.joined, u, s.own_user_id);
        if (s.next_batch) |old| s.gpa.free(old);
        s.next_batch = token;
    }

    fn room(s: *Rooms, room_id: []const u8, membership: Membership) Allocator.Error!*Room {
        if (s.map.get(room_id)) |r| return r;
        try s.map.ensureUnusedCapacity(s.gpa, 1);
        const r = try s.gpa.create(Room);
        errdefer s.gpa.destroy(r);
        r.* = .{ .gpa = s.gpa, .id = try s.gpa.dupe(u8, room_id), .membership = membership, .state = .initContext(s.gpa, .{ .key = .fromAddress(@intFromPtr(r)) }) };
        s.map.putAssumeCapacityNoClobber(r.id, r);
        return r;
    }
};

test "hash flooding: user IDs, state keys and display names chosen to collide stay cheap" {
    const gpa = std.testing.allocator;
    var s: Rooms = try .init(gpa, "@me:example.org");
    defer s.deinit();
    const r = try s.room("!r:example.org", .joined);
    const n = 2000;
    keyedhash.test_compares = 0;
    var have: usize = 0;
    var i: u64 = 0;
    var buf: [32]u8 = undefined;
    while (have < n) : (i += 1) {
        const name = try std.mem.print(&buf, "n{d}", .{i});
        // One probe chain under the unseeded Wyhash the name table used.
        if (std.hash.Wyhash.hash(0, name) & 0xfff != 0) continue;
        try r.countName(name);
        // `countName` owns a copy of a new name.
        have += 1;
    }
    for (0..n) |k| {
        const user = try std.mem.print(&buf, "@u{d}:x", .{k});
        try std.testing.expect(!r.members.contains(user));
    }
    try std.testing.expectEqual(@as(u32, n), r.names.count());
    try std.testing.expect(keyedhash.test_compares < n);
}
