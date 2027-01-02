// SPDX-License-Identifier: MIT

//! A tunnel without a handler: one that an extended CONNECT opened and whose handler has returned
//! (`Server.Upgraded.leave`). The connection's task brings what the client sends, any task sends the other way, and
//! nothing stands in between, so that thousands of tunnels cost their memory and no thread.

const std = @import("std");

/// Embed it in what the tunnel has of its own, and come back to that with `@fieldParentPtr`. It stays where it is from
/// `leave` until the tunnel is over: until `on_end` has returned, or `end` or `reset` has answered true.
pub const LeftTunnel = struct {
    /// Octets of the client, in the order it sent them and cut anywhere; `bytes` lasts for the call. Called on the
    /// task that reads the connection (for what had come before, on the handler's, inside `leave`), one call at a
    /// time, **with the lock of the whole connection held**: take what is there and go, wait for nothing, and call
    /// nothing of this tunnel but `reply`. (`Detached` of the same connection may be called too, without a lock of
    /// your own. For another connection, or where your own lock is needed, note the octets and publish them from
    /// another task.) The client's window is given back as the call returns, so what is not
    /// taken here is lost: a tunnel that cannot keep up drops, or ends.
    on_data: *const fn (t: *LeftTunnel, bytes: []const u8) Next,
    /// The tunnel is over, and this is the last call for it: on the task of the connection or the handler's, without
    /// the lock, and never before the handler has returned. Afterwards the memory is the caller's. Not called after
    /// an `end` or `reset` that answered true.
    ///
    /// No `send`, `end` or `reset` may be inside once this has returned, since the connection may be gone then. Who
    /// calls them from another task holds a lock of its own around each call, and takes the same lock here.
    on_end: *const fn (t: *LeftTunnel, why: End) void,
    /// For `on_data` to say: the client is in the middle of something and may not end its side here. If it does, the
    /// stream is reset and not ended in order. `on_end` is told `peer_ended` all the same. `leave` begins with false.
    midway: bool = false,

    // ── the connection's, from `leave` on ────────────────────────────────
    session: *anyopaque = undefined,
    vtable: *const VTable = undefined,
    id: u62 = 0,
    /// Nothing of `session` is touched: before `leave`, once `on_end` is called, and after an `end` or `reset` that
    /// answered true.
    over: std.atomic.Value(bool) = .init(true),
    /// `on_data` ended it.
    ended: bool = false,
    why: End = .closed,
    next: ?*LeftTunnel = null,

    /// What `on_data` wants to become of the tunnel.
    pub const Next = enum {
        proceed,
        /// Close it in order: our side ends, and the client is told to send no more. `on_end` follows.
        end,
        /// Break it off: the client broke a rule of what is spoken in the tunnel. `on_end` follows.
        reset,
    };

    pub const End = enum {
        /// The client ended its side; ours is ended with it (or reset: `midway`).
        peer_ended,
        /// The client reset the stream or broke a rule of HTTP, or the handler failed after `leave`.
        reset,
        /// The connection is over.
        closed,
        /// `on_data` asked for it.
        ended,
    };

    pub const SendError = error{
        /// There is no room now: the client's window, what waits for the connection already, or no task of the
        /// dispatcher to carry it. Nothing was taken, and nobody tells when there is room again: drop it, or try
        /// again later.
        WouldBlock,
        /// The tunnel takes nothing more: it is over, or about to be told so.
        Closed,
    };

    pub const LeaveError = error{
        /// Not an extended CONNECT, or a connection that runs its handlers one after another.
        Unsupported,
        /// The tunnel is over already.
        Closed,
        WriteFailed,
    };

    pub const VTable = struct {
        send: *const fn (session: *anyopaque, id: u62, bytes: []const u8, held: bool) SendError!void,
        finish: *const fn (session: *anyopaque, id: u62, how: Next) bool,
    };

    /// `bytes` to the client, all of them or none. From any task but not from `on_data` or `on_end`, and it never
    /// waits for the client: a task of the connection's dispatcher carries the octets to the socket, one for all
    /// tunnels of a connection and only while there is something to carry.
    ///
    /// After a true `end` or `reset` it is `Closed`, like every call once the tunnel is over, as long as the memory is
    /// still this tunnel's and the calls are made one at a time (the lock that `on_end` speaks of).
    pub fn send(t: *LeftTunnel, bytes: []const u8) SendError!void {
        if (t.over.load(.acquire)) return error.Closed;
        return t.vtable.send(t.session, t.id, bytes, false);
    }

    /// `send` from inside `on_data`.
    pub fn reply(t: *LeftTunnel, bytes: []const u8) SendError!void {
        return t.vtable.send(t.session, t.id, bytes, true);
    }

    /// Ends our side in order and tells the client to send no more. True: the tunnel is over, no call for it runs
    /// or comes, and the memory is the caller's again. False: it was over before, and `on_end` comes, runs or has
    /// come, unless an `end` or `reset` before this one was told true. Not from `on_data` or `on_end`.
    pub fn end(t: *LeftTunnel) bool {
        return t.finish(.end);
    }

    /// As `end`, and the client sees a tunnel that broke off.
    pub fn reset(t: *LeftTunnel) bool {
        return t.finish(.reset);
    }

    fn finish(t: *LeftTunnel, how: Next) bool {
        if (t.over.load(.acquire) or !t.vtable.finish(t.session, t.id, how)) return false;
        // The connection knows nothing of it any more and may go without a word.
        t.over.store(true, .release);
        return true;
    }
};
