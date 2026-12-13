// SPDX-License-Identifier: MIT

//! An HTTP request the caller is asked to send, as data.

const std = @import("std");
const backup = @import("backup.zig");
const json = @import("json.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;

/// Identifies a request to `Machine.completed` and `Machine.failed`, and is the
/// transaction id where the endpoint has one.
pub const RequestId = [32]u8;

pub const Request = struct {
    id: RequestId,
    kind: Kind,
    method: Method,
    /// Path and query, to be put behind the homeserver's base URL.
    target: []const u8,
    /// The body, JSON. All these requests need the access token.
    body: Value,
    /// Of a `room_message`.
    room: ?Room = null,

    pub const Room = struct { id: []const u8, event_type: []const u8 };

    pub const Method = enum { POST, PUT };
    pub const Kind = enum {
        keys_upload,
        keys_query,
        keys_claim,
        to_device,
        /// The server wants the user's consent for this one: it answers 401 with the
        /// ways to give it, and the request is sent again with the member `auth`
        /// added to `body` (specification, "User-Interactive Authentication API").
        /// Not a failure until the user gives up. The other requests need not wait.
        signing_keys_upload,
        signatures_upload,
        /// `body` is the content of an event for the room `room`. If that room is
        /// encrypted, send `encrypted` in its place.
        room_message,
        /// Makes a new backup of room keys (`Machine.createBackup`).
        backup_version,
        /// Puts room keys into the backup.
        backup_keys,
    };

    /// This `room_message` with the content that `Machine.encrypt` made of `body`
    /// for `room.event_type`. It stays the same request: a repetition may be
    /// encrypted anew, and the server takes only one.
    pub fn encrypted(r: *const Request, arena: Allocator, content: Value) Allocator.Error!Request {
        const room = r.room orelse @panic("matrix-crypto: Request.encrypted: not a room_message");
        return roomMessage(arena, r.id, room.id, "m.room.encrypted", content);
    }
};

pub fn keysUpload(id: RequestId, body: Value) Request {
    return .{ .id = id, .kind = .keys_upload, .method = .POST, .target = "/_matrix/client/v3/keys/upload", .body = body };
}

pub fn keysQuery(id: RequestId, body: Value) Request {
    return .{ .id = id, .kind = .keys_query, .method = .POST, .target = "/_matrix/client/v3/keys/query", .body = body };
}

pub fn keysClaim(id: RequestId, body: Value) Request {
    return .{ .id = id, .kind = .keys_claim, .method = .POST, .target = "/_matrix/client/v3/keys/claim", .body = body };
}

pub fn signingKeysUpload(id: RequestId, body: Value) Request {
    return .{ .id = id, .kind = .signing_keys_upload, .method = .POST, .target = "/_matrix/client/v3/keys/device_signing/upload", .body = body };
}

pub fn signaturesUpload(id: RequestId, body: Value) Request {
    return .{ .id = id, .kind = .signatures_upload, .method = .POST, .target = "/_matrix/client/v3/keys/signatures/upload", .body = body };
}

/// `messages`: user → device → content.
pub fn toDevice(arena: Allocator, id: RequestId, event_type: []const u8, messages: Value) Allocator.Error!Request {
    return .{
        .id = id,
        .kind = .to_device,
        .method = .PUT,
        .target = try arena.print("/_matrix/client/v3/sendToDevice/{f}/{s}", .{ PathSegment{ .text = event_type }, &id }),
        .body = try json.build(arena, .{ .messages = messages }),
    };
}

pub fn roomMessage(arena: Allocator, id: RequestId, room: []const u8, event_type: []const u8, content: Value) Allocator.Error!Request {
    return .{
        .id = id,
        .kind = .room_message,
        .method = .PUT,
        .target = try arena.print("/_matrix/client/v3/rooms/{f}/send/{f}/{s}", .{ PathSegment{ .text = room }, PathSegment{ .text = event_type }, &id }),
        .body = content,
        .room = .{ .id = room, .event_type = event_type },
    };
}

pub fn backupVersion(id: RequestId, body: Value) Request {
    return .{ .id = id, .kind = .backup_version, .method = .POST, .target = "/_matrix/client/v3/room_keys/version", .body = body };
}

pub fn backupKeys(arena: Allocator, id: RequestId, version: []const u8, body: Value) Allocator.Error!Request {
    return .{
        .id = id,
        .kind = .backup_keys,
        .method = .PUT,
        .target = try backupPath(arena, version, .all),
        .body = body,
    };
}

/// Where to GET keys of the backup `version` (`Machine.backup`) for `Machine.importBackup`.
pub fn backupPath(arena: Allocator, version: []const u8, what: backup.Part) Allocator.Error![]const u8 {
    const base = "/_matrix/client/v3/room_keys/keys";
    const v: PathSegment = .{ .text = version };
    return switch (what) {
        .all => arena.print(base ++ "?version={f}", .{v}),
        .room => |room| arena.print(base ++ "/{f}?version={f}", .{ PathSegment{ .text = room }, v }),
        .session => |s| arena.print(base ++ "/{f}/{f}?version={f}", .{ PathSegment{ .text = s.room }, PathSegment{ .text = s.id }, v }),
    };
}

/// Percent-encodes everything but the unreserved characters.
pub const PathSegment = struct {
    text: []const u8,

    pub fn format(s: PathSegment, w: *std.Io.Writer) std.Io.Writer.Error!void {
        for (s.text) |c| switch (c) {
            'a'...'z', 'A'...'Z', '0'...'9', '-', '.', '_', '~' => try w.writeByte(c),
            else => try w.print("%{X:0>2}", .{c}),
        };
    }
};

test "a path segment cannot leave its place" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const r = try toDevice(arena.allocator(), @splat('0'), "m.room/../x?y#z", .null);
    try std.testing.expectEqualStrings("/_matrix/client/v3/sendToDevice/m.room%2F..%2Fx%3Fy%23z/00000000000000000000000000000000", r.target);
}
