// SPDX-License-Identifier: MIT

//! The connection IDs of one connection (RFC 9000 §5.1): those the peer addresses us with, and those
//! we address it with. Fixed slots on both sides: whatever a peer sends, nothing here grows.

const std = @import("std");
const types = @import("types.zig");
const frame = @import("frame.zig");
const TransportError = @import("error_code.zig").TransportError;
const Cid = types.Cid;

/// Connection IDs of ours a peer may hold at once, whatever it says it could.
pub const max_local = 4;
/// Connection IDs of the peer we keep: our `active_connection_id_limit`.
pub const max_remote = 4;
/// RETIRE_CONNECTION_ID frames not yet acknowledged.
pub const max_retiring = 8;
/// Numbers of the peer retired before a lower one was.
pub const max_gone = 8;

pub const Local = struct {
    slots: [max_local]Slot = @splat(.{}),
    /// The sequence number of the next one.
    next: u62 = 0,
    /// The length of every one: a short header does not say it.
    len: u8,

    const Slot = struct {
        state: enum { free, active, retired } = .free,
        /// NEW_CONNECTION_ID has to be sent.
        owed: bool = false,
        seq: u62 = 0,
        cid: Cid = .{},
        token: [16]u8 = @splat(0),
    };

    pub const Request = union(enum) {
        /// So many more are wanted: `add` each.
        wanted: u8,
        /// The peer has retired this one: route it here no more.
        retired: Cid,
    };

    pub fn init(first: *const Cid) Local {
        var l: Local = .{ .len = first.len };
        l.slots[0] = .{ .state = .active, .cid = first.* };
        l.next = 1;
        return l;
    }

    /// The sequence number of the one that is `dcid`.
    pub fn find(l: *const Local, dcid: []const u8) ?u62 {
        for (&l.slots) |*s| if (s.state == .active and s.cid.eql(dcid)) return s.seq;
        return null;
    }

    fn active(l: *const Local) u8 {
        var n: u8 = 0;
        for (&l.slots) |*s| n += @intFromBool(s.state == .active);
        return n;
    }

    /// What the endpoint has to do. `limit` is the peer's `active_connection_id_limit`. A retired one
    /// is given out once.
    pub fn request(l: *Local, limit: u62) ?Request {
        for (&l.slots) |*s| if (s.state == .retired) {
            s.state = .free;
            return .{ .retired = s.cid };
        };
        if (l.len == 0) return null;
        const most: u8 = @intCast(@min(limit, max_local));
        const have = l.active();
        return if (have < most) .{ .wanted = most - have } else null;
    }

    /// `error.Full`: not asked for. A length other than that of the first one is a mistake of the
    /// caller too, and refused the same way.
    pub fn add(l: *Local, cid: *const Cid, token: *const [16]u8, limit: u62) error{Full}!void {
        if (cid.len != l.len or l.len == 0 or l.active() >= limit) return error.Full;
        for (&l.slots) |*s| if (s.state == .free) {
            s.* = .{ .state = .active, .owed = true, .seq = l.next, .cid = cid.*, .token = token.* };
            l.next += 1;
            return;
        };
        return error.Full;
    }

    /// RETIRE_CONNECTION_ID. `used` is the one the packet with the frame was addressed to. True if one
    /// went that was there.
    pub fn retire(l: *Local, seq: u62, used: ?u62) error{ProtocolViolation}!bool {
        if (seq >= l.next or (used != null and used.? == seq)) return error.ProtocolViolation;
        for (&l.slots) |*s| if (s.state == .active and s.seq == seq) {
            s.state = .retired;
            s.owed = false;
            return true;
        };
        return false;
    }

    /// The next frame to send, null when none is owed.
    pub fn owed(l: *Local) ?*Slot {
        for (&l.slots) |*s| if (s.owed) return s;
        return null;
    }

    /// The packet with the frame for `seq` was lost.
    pub fn lost(l: *Local, seq: u62) void {
        for (&l.slots) |*s| if (s.state == .active and s.seq == seq) {
            s.owed = true;
        };
    }
};

pub const Remote = struct {
    slots: [max_remote]Slot = @splat(.{}),
    /// The one in use.
    current: u8 = 0,
    /// Everything below was retired, or is as soon as it comes.
    retired_below: u62 = 0,
    /// What was retired above that: a path gives its own up whatever its number. A NEW_CONNECTION_ID
    /// that comes again for one of these is nothing new (RFC 9000 §19.15).
    gone: [max_gone]u62 = undefined,
    gone_count: u8 = 0,
    retiring: [max_retiring]Retiring = @splat(.{}),

    const Slot = struct {
        used: bool = false,
        seq: u62 = 0,
        cid: Cid = .{},
        /// Null for one that came without: a client's first.
        token: ?[16]u8 = null,
        /// Packets go or went to it. Before that its token is nobody's business (RFC 9000 §10.3.1).
        addressed: bool = false,
    };
    const Retiring = struct { state: enum { free, owed, sent } = .free, seq: u62 = 0 };

    pub fn init(cid0: *const Cid) Remote {
        var r: Remote = .{};
        r.slots[0] = .{ .used = true, .cid = cid0.*, .addressed = true };
        return r;
    }

    pub fn cid(r: *const Remote) *const Cid {
        return &r.slots[r.current].cid;
    }

    pub fn cidOf(r: *const Remote, seq: u62) ?*const Cid {
        for (&r.slots) |*s| if (s.used and s.seq == seq) return &s.cid;
        return null;
    }

    /// The one with sequence number 0 while it is there: the Source Connection ID of the handshake.
    pub fn first(r: *Remote) ?*Slot {
        for (&r.slots) |*s| if (s.used and s.seq == 0) return s;
        return null;
    }

    /// NEW_CONNECTION_ID (RFC 9000 §19.15). Returns the code to close with, null if all is well.
    pub fn onNew(r: *Remote, f: *const frame.NewConnectionId) ?TransportError {
        // §19.15: a peer that is addressed without a connection ID cannot hand out others.
        if (r.cid().len == 0) return .protocol_violation;
        const new = Cid.init(f.cid) catch return .frame_encoding_error;
        for (&r.slots) |*s| if (s.used) {
            const same = s.cid.eql(f.cid);
            if (same != (s.seq == f.sequence)) return .protocol_violation;
            if (same) {
                if (s.token) |*t| {
                    if (!std.crypto.timing_safe.eql([16]u8, t.*, f.reset_token)) return .protocol_violation;
                } else s.token = f.reset_token;
            }
        };
        r.raise(f.retire_prior_to);
        const moves = r.slots[r.current].seq < r.retired_below;
        for (&r.slots) |*s| if (s.used and s.seq < r.retired_below) {
            s.used = false;
            if (!r.retire(s.seq)) return .connection_id_limit_error;
        };
        if (f.sequence < r.retired_below) {
            if (!r.retire(f.sequence)) return .connection_id_limit_error;
        } else known: {
            for (&r.slots) |*s| if (s.used and s.seq == f.sequence) break :known;
            for (r.gone[0..r.gone_count]) |seq| if (seq == f.sequence) break :known;
            for (&r.slots) |*s| if (!s.used) {
                s.* = .{ .used = true, .seq = f.sequence, .cid = new, .token = f.reset_token };
                break :known;
            };
            return .connection_id_limit_error;
        }
        if (moves) {
            // One in use belongs to another path; it is better than none.
            r.current = r.lowest(false) orelse r.lowest(true) orelse
                // Everything was retired and nothing given for it.
                return .protocol_violation;
            r.slots[r.current].addressed = true;
        }
        return null;
    }

    /// The lowest one, among those that packets went to already or among the others.
    fn lowest(r: *const Remote, addressed: bool) ?u8 {
        var best: ?u8 = null;
        for (&r.slots, 0..) |*s, i| {
            if (s.used and s.addressed == addressed and (best == null or s.seq < r.slots[best.?].seq)) best = @intCast(i);
        }
        return best;
    }

    /// One that no packet went to yet, for another path (RFC 9000 §9.5): its number, null if the peer
    /// has given none. Null as well while so many are being retired that there would be no room to
    /// give up all those in use. It is `use` that takes it.
    pub fn spare(r: *const Remote) ?u62 {
        var in_use: usize = 1;
        for (&r.slots) |*s| in_use += @intFromBool(s.used and s.addressed);
        var under_way: usize = 0;
        for (&r.retiring) |*x| under_way += @intFromBool(x.state != .free);
        if (r.gone_count + in_use > max_gone or under_way + in_use > max_retiring) return null;
        return r.slots[r.lowest(false) orelse return null].seq;
    }

    /// The number the path in use should go on with, so that what was given up can be forgotten: those numbers are
    /// remembered until every lower one has gone too, and the lowest is often the one in use, which nothing else ever
    /// retires. Null while there is room for all in use, and while it cannot be: the peer has given no unused one, or
    /// has not acknowledged so many retirements that a `retire_prior_to` of its might find no place for its own.
    pub fn renewal(r: *const Remote) ?u62 {
        if (r.gone_count + max_remote < max_gone or r.gone_count == max_gone) return null;
        var under_way: usize = 0;
        for (&r.retiring) |*x| under_way += @intFromBool(x.state != .free);
        if (under_way + max_remote >= max_retiring) return null;
        return r.slots[r.lowest(false) orelse return null].seq;
    }

    /// Packets go to the one with this number from now on. False: it is not there (any more).
    pub fn use(r: *Remote, seq: u62) bool {
        for (&r.slots, 0..) |*s, i| if (s.used and s.seq == seq) {
            r.current = @intCast(i);
            s.addressed = true;
            return true;
        };
        return false;
    }

    /// The path that used `seq` is over. Not for the one in use now. False: there is no room to
    /// remember it, because the peer acknowledges nothing.
    pub fn giveUp(r: *Remote, seq: u62) bool {
        for (&r.slots) |*s| if (s.used and s.seq == seq) {
            std.debug.assert(s != &r.slots[r.current]);
            // The lowest one needs no place.
            const lowest_of_all = seq == r.retired_below;
            if ((!lowest_of_all and r.gone_count == max_gone) or !r.retire(seq)) return false;
            s.used = false;
            if (!lowest_of_all) {
                r.gone[r.gone_count] = seq;
                r.gone_count += 1;
            }
            r.raise(if (lowest_of_all) seq +| 1 else r.retired_below);
            return true;
        };
        return true;
    }

    /// `retired_below` is at least `to`, and past every number in `gone` that follows it.
    fn raise(r: *Remote, to: u62) void {
        r.retired_below = @max(r.retired_below, to);
        var i: usize = 0;
        while (i < r.gone_count) {
            if (r.gone[i] > r.retired_below) {
                i += 1;
                continue;
            }
            if (r.gone[i] == r.retired_below) r.retired_below +|= 1;
            r.gone_count -= 1;
            r.gone[i] = r.gone[r.gone_count];
            i = 0;
        }
    }

    /// RETIRE_CONNECTION_ID is owed for `seq`, once. False: more are under way than a ring holds.
    fn retire(r: *Remote, seq: u62) bool {
        for (&r.retiring) |*x| if (x.state != .free and x.seq == seq) return true;
        for (&r.retiring) |*x| if (x.state == .free) {
            x.* = .{ .state = .owed, .seq = seq };
            return true;
        };
        return false;
    }

    pub fn owed(r: *Remote) ?*Retiring {
        for (&r.retiring) |*x| if (x.state == .owed) return x;
        return null;
    }

    pub fn acked(r: *Remote, seq: u62) void {
        for (&r.retiring) |*x| if (x.state != .free and x.seq == seq) {
            x.state = .free;
        };
    }

    pub fn lost(r: *Remote, seq: u62) void {
        for (&r.retiring) |*x| if (x.state == .sent and x.seq == seq) {
            x.state = .owed;
        };
    }

    /// Is this the token of a connection ID in use (RFC 9000 §10.3.1)? Looks at every slot in constant
    /// time: which one matched, or how nearly, does not show.
    pub fn isResetToken(r: *const Remote, tail: *const [16]u8) bool {
        var hit: u8 = 0;
        for (&r.slots) |*s| {
            if (!s.used or !s.addressed) continue;
            const token = s.token orelse continue;
            hit |= @intFromBool(std.crypto.timing_safe.eql([16]u8, token, tail.*));
        }
        return hit != 0;
    }
};
