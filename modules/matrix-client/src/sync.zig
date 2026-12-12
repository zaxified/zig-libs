// SPDX-License-Identifier: MIT

//! A `/sync` response as typed views over its JSON.
//!
//! One event a client cannot read must not stop it from reading the rest, for
//! good: the next request would bring the same response again. So anything
//! malformed below the top level is left out and counted in `skipped`.

const std = @import("std");
const matrix_json = @import("matrix-json");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;

pub const Event = struct {
    kind: []const u8,
    /// Absent on account data and ephemeral events.
    sender: ?[]const u8,
    /// Set on a state event, and only there.
    state_key: ?[]const u8,
    /// Absent on stripped state, to-device and ephemeral events.
    event_id: ?[]const u8,
    origin_server_ts: ?i64,
    /// Always an object.
    content: Value,
    /// The whole event.
    raw: Value,

    /// Null when the event has no type or no content, or a field of the wrong type.
    pub fn from(value: Value) ?Event {
        const o = object(value) orelse return null;
        const content = o.get("content") orelse return null;
        if (content != .object) return null;
        return .{
            .kind = string(o.get("type")) orelse return null,
            .sender = (optional(o, "sender") catch return null),
            .state_key = (optional(o, "state_key") catch return null),
            .event_id = (optional(o, "event_id") catch return null),
            .origin_server_ts = if (o.get("origin_server_ts")) |v| (if (v == .integer) v.integer else null) else null,
            .content = content,
            .raw = value,
        };
    }

    /// A text field of the content; null when there is none, or when this
    /// event was built by hand with a content that is no object.
    pub fn text(e: Event, name: []const u8) ?[]const u8 {
        if (e.content != .object) return null;
        return string(e.content.object.get(name));
    }
};

pub const Timeline = struct {
    events: []const Event = &.{},
    /// Events between the last response and this one were left out; they can be
    /// fetched with `api.messages` from `prev_batch`.
    limited: bool = false,
    prev_batch: ?[]const u8 = null,
};

/// Null: not said, so unchanged.
pub const Summary = struct {
    heroes: ?[]const []const u8 = null,
    joined: ?u64 = null,
    invited: ?u64 = null,
};

/// What the server counts as unread; a count it leaves out, or the whole object,
/// is 0 (as matrix-sdk-base reads it).
pub const Unread = struct { highlights: u64 = 0, notifications: u64 = 0 };

/// A room the user is in, or has just left.
pub const Room = struct {
    room_id: []const u8,
    /// State before the timeline; empty when `state_after` is set.
    state: []const Event = &.{},
    /// State changes up to the end of the timeline. When set, even if empty, the
    /// state events in the timeline are no news about the state.
    state_after: ?[]const Event = null,
    timeline: Timeline = .{},
    ephemeral: []const Event = &.{},
    account_data: []const Event = &.{},
    summary: Summary = .{},
    unread: Unread = .{},
};

/// A room the user is invited to or has knocked on.
pub const Preview = struct {
    room_id: []const u8,
    /// Stripped state: no proof stands behind it, and no event IDs.
    state: []const Event,
};

pub const Response = struct {
    next_batch: []const u8,
    joined: []const Room = &.{},
    left: []const Room = &.{},
    invited: []const Preview = &.{},
    knocked: []const Preview = &.{},
    to_device: []const Event = &.{},
    account_data: []const Event = &.{},
    presence: []const Event = &.{},
    /// Users whose devices changed, or who now share a room with the user.
    devices_changed: []const []const u8 = &.{},
    /// Users who no longer share an encrypted room.
    devices_left: []const []const u8 = &.{},
    /// Algorithm → unclaimed one-time keys on the server. Null: not said.
    one_time_keys: ?Value = null,
    /// Algorithms with an unused fallback key. Null: the server has none of it.
    unused_fallback_keys: ?[]const []const u8 = null,
    /// Malformed events and rooms that were left out.
    skipped: usize = 0,
};

pub const Error = Allocator.Error || error{
    /// Not an object with a `next_batch`; nothing of it may be used.
    Malformed,
};

/// The result points into `value` and `arena`.
pub fn parse(arena: Allocator, value: Value) Error!Response {
    const top = object(value) orelse return error.Malformed;
    var p: Parser = .{ .arena = arena };
    var out: Response = .{ .next_batch = string(top.get("next_batch")) orelse return error.Malformed };
    if (field(top, "rooms")) |rooms| {
        out.joined = try p.rooms(rooms, "join");
        out.left = try p.rooms(rooms, "leave");
        out.invited = try p.previews(rooms, "invite", "invite_state");
        out.knocked = try p.previews(rooms, "knock", "knock_state");
    }
    out.to_device = try p.batch(top, "to_device");
    out.account_data = try p.batch(top, "account_data");
    out.presence = try p.batch(top, "presence");
    if (field(top, "device_lists")) |lists| {
        out.devices_changed = try p.strings(lists.get("changed")) orelse &.{};
        out.devices_left = try p.strings(lists.get("left")) orelse &.{};
    }
    if (top.get("device_one_time_keys_count")) |counts| {
        if (counts == .object) out.one_time_keys = counts;
    }
    out.unused_fallback_keys = try p.strings(top.get("device_unused_fallback_key_types"));
    out.skipped = p.skipped;
    return out;
}

/// A page of `api.messages`.
pub const Page = struct {
    events: []const Event,
    /// State needed to show these events, with members loaded lazily.
    state: []const Event,
    /// Pass as `from` to go on. Null: there is nothing more.
    end: ?[]const u8,
    skipped: usize,
};

pub fn parsePage(arena: Allocator, value: Value) Error!Page {
    const top = object(value) orelse return error.Malformed;
    var p: Parser = .{ .arena = arena };
    const chunk = top.get("chunk") orelse return error.Malformed;
    if (chunk != .array) return error.Malformed;
    return .{
        .events = try p.events(chunk),
        .state = try p.events(top.get("state")),
        .end = string(top.get("end")),
        .skipped = p.skipped,
    };
}

const Parser = struct {
    arena: Allocator,
    skipped: usize = 0,

    fn rooms(p: *Parser, all: std.json.ObjectMap, key: []const u8) Allocator.Error![]const Room {
        const map = field(all, key) orelse return &.{};
        var out: std.ArrayList(Room) = try .initCapacity(p.arena, map.count());
        for (map.keys(), map.values()) |room_id, value| {
            const o = p.room(room_id, value) orelse continue;
            var r: Room = .{
                .room_id = room_id,
                .state = try p.batch(o, "state"),
                .ephemeral = try p.batch(o, "ephemeral"),
                .account_data = try p.batch(o, "account_data"),
            };
            if (field(o, "state_after") != null) r.state_after = try p.batch(o, "state_after");
            if (field(o, "timeline")) |t| r.timeline = .{
                .events = try p.events(t.get("events")),
                .limited = if (t.get("limited")) |l| l == .bool and l.bool else false,
                .prev_batch = string(t.get("prev_batch")),
            };
            if (field(o, "summary")) |s| r.summary = .{
                .heroes = try p.strings(s.get("m.heroes")),
                .joined = count(s.get("m.joined_member_count")),
                .invited = count(s.get("m.invited_member_count")),
            };
            if (field(o, "unread_notifications")) |u| r.unread = .{
                .highlights = count(u.get("highlight_count")) orelse 0,
                .notifications = count(u.get("notification_count")) orelse 0,
            };
            out.appendAssumeCapacity(r);
        }
        return out.items;
    }

    fn previews(p: *Parser, all: std.json.ObjectMap, key: []const u8, state: []const u8) Allocator.Error![]const Preview {
        const map = field(all, key) orelse return &.{};
        var out: std.ArrayList(Preview) = try .initCapacity(p.arena, map.count());
        for (map.keys(), map.values()) |room_id, value| {
            const o = p.room(room_id, value) orelse continue;
            out.appendAssumeCapacity(.{ .room_id = room_id, .state = try p.batch(o, state) });
        }
        return out.items;
    }

    fn room(p: *Parser, room_id: []const u8, value: Value) ?std.json.ObjectMap {
        if (matrix_json.RoomId.parse(room_id)) |_| {
            if (object(value)) |o| return o;
        } else |_| {}
        p.skipped += 1;
        return null;
    }

    fn batch(p: *Parser, o: std.json.ObjectMap, key: []const u8) Allocator.Error![]const Event {
        const b = field(o, key) orelse return &.{};
        return p.events(b.get("events"));
    }

    fn events(p: *Parser, value: ?Value) Allocator.Error![]const Event {
        const v = value orelse return &.{};
        if (v != .array) {
            p.skipped += 1;
            return &.{};
        }
        var out: std.ArrayList(Event) = try .initCapacity(p.arena, v.array.items.len);
        for (v.array.items) |item| {
            if (Event.from(item)) |e| out.appendAssumeCapacity(e) else p.skipped += 1;
        }
        return out.items;
    }

    fn strings(p: *Parser, value: ?Value) Allocator.Error!?[]const []const u8 {
        const v = value orelse return null;
        if (v != .array) return null;
        var out: std.ArrayList([]const u8) = try .initCapacity(p.arena, v.array.items.len);
        for (v.array.items) |item| {
            if (string(item)) |s| out.appendAssumeCapacity(s) else p.skipped += 1;
        }
        return out.items;
    }
};

fn object(value: Value) ?std.json.ObjectMap {
    return if (value == .object) value.object else null;
}

fn field(o: std.json.ObjectMap, key: []const u8) ?std.json.ObjectMap {
    return object(o.get(key) orelse return null);
}

fn string(value: ?Value) ?[]const u8 {
    const v = value orelse return null;
    return if (v == .string) v.string else null;
}

fn optional(o: std.json.ObjectMap, key: []const u8) error{WrongType}!?[]const u8 {
    const v = o.get(key) orelse return null;
    return switch (v) {
        .string => |s| s,
        .null => null,
        else => error.WrongType,
    };
}

fn count(value: ?Value) ?u64 {
    const v = value orelse return null;
    return if (v == .integer) std.math.cast(u64, v.integer) else null;
}
