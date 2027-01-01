// SPDX-License-Identifier: MIT

//! The server side of the RFC 4254 connection protocol in Go
//! `x/crypto/ssh`'s shape: the application is handed every channel the
//! client opens (`NewChannel`, accepted or rejected with a reason), every
//! request on a channel (`exec`, `pty-req`, `env`, `signal`, …) and every
//! global request (`tcpip-forward`, `streamlocal-forward@openssh.com`,
//! `keepalive@openssh.com`, …), and drives each channel as a byte stream
//! (`Channel.read` / `write` / `writeStderr` / `closeWrite` / `close` /
//! `sendRequest`). It can open channels towards the client too
//! (`ServerConn.openChannel`: `forwarded-tcpip` for a remote forward it
//! granted).
//!
//! Go hands these out on Go channels read by goroutines. A Zig library with
//! a single-owner transport cannot, so the same stream is pulled:
//! `ServerConn.next` returns one `Event` at a time, in the order the client
//! sent them. A blocking call (`read` with nothing buffered, `write` waiting
//! for window space, a `sendRequest` waiting for its reply, `openChannel`)
//! reads the connection meanwhile and queues what it meets for later `next`
//! calls (bounded by `Options.max_pending_events`).
//!
//!     var t = try ssh.server.accept(reader, writer, gpa, .{ .host_keys = &keys });
//!     defer t.deinit();
//!     var conn = try ssh.serverconn.newServerConn(&t, gpa, auth_config, .{});
//!     defer conn.deinit();
//!     while (true) switch (try conn.next()) {
//!         .new_channel => |nc| if (std.mem.eql(u8, nc.kind, "session")) {
//!             _ = try nc.accept();
//!         } else try nc.reject(.unknown_channel_type, "no"),
//!         .channel_request => |req| ..., // req.channel, req.kind, req.payload, req.reply(ok, "")
//!         .global_request => |req| try req.reply(false, ""),
//!         .data, .eof => |ch| ..., // ch.read(&buf)
//!         .closed => {},
//!         .disconnected => break,
//!     };
//!
//! Lifetimes. An event's slices (`kind`, `payload`, `extra`) are valid until
//! the next `next` call. A request or a new channel left unanswered when
//! `next` is called again is answered for the application: a channel open
//! with OPEN_FAILURE `administratively_prohibited`, a `want_reply` request
//! with FAILURE (Go's `DiscardRequests` / `Reject`). A `*Channel` is valid
//! until the `next` call that follows its `.closed` event; the peer's CLOSE
//! is answered with ours at once (RFC 4254 §5.3). The `ServerConn` must not
//! move after `init` (events and channels point at it).
//!
//! Flow control: the window granted to the client is refilled only as the
//! application reads (`Channel.read`), so a channel's unread data is bounded
//! by `Options.window_size`, as in Go. Extended data from the client is
//! counted and dropped. This module still opens no socket: what a
//! `direct-tcpip` or `tcpip-forward` means is the application's business.

const std = @import("std");
const transport = @import("transport.zig");
const messages = @import("messages.zig");
const userauth = @import("userauth.zig");
const connection = @import("connection.zig");

const Cursor = messages.Cursor;
const MT = messages.MessageType;

/// Errors of the connection-protocol calls. `TooManyPendingEvents`: the
/// client sent more opens and requests than `Options.max_pending_events`
/// while the application was blocked in a call. `StaleEvent`: a
/// `Request.reply` / `NewChannel.accept` / `reject` for an event that
/// `next` already moved past, or answered twice.
pub const Error = connection.ChannelError || error{ TooManyPendingEvents, StaleEvent };

pub const Options = struct {
    /// Window granted to the client per channel (and refilled as the
    /// application reads): the most unread data a channel buffers.
    window_size: u32 = connection.default_window_size,
    /// Largest CHANNEL_DATA payload the client may send in one packet.
    max_packet_size: u32 = connection.default_max_packet_size,
    /// Channels at once, with the client's opens that the application has not
    /// answered yet counted in; one more open is refused with
    /// `resource_shortage` before the application sees it. Channels the
    /// application opens itself (`openChannel`) take a place and are not
    /// refused one.
    max_channels: u32 = 64,
    /// Opens, requests and channel state changes queued while the
    /// application is blocked in a call (and not yet taken by `next`).
    max_pending_events: u32 = 256,
};

/// One thing the client did, in wire order.
pub const Event = union(enum) {
    /// SSH_MSG_CHANNEL_OPEN (§5.1): `accept` or `reject` it.
    new_channel: NewChannel,
    /// SSH_MSG_GLOBAL_REQUEST (§4): `tcpip-forward`, `cancel-tcpip-forward`,
    /// `streamlocal-forward@openssh.com`, `keepalive@openssh.com`, … .
    global_request: Request,
    /// SSH_MSG_CHANNEL_REQUEST (§5.4) on an accepted channel
    /// (`Request.channel`): `pty-req`, `env`, `shell`, `exec`, `subsystem`,
    /// `window-change`, `signal`, … .
    channel_request: Request,
    /// Data arrived on the channel: `Channel.read` it. A blocking `read`
    /// may already have taken it.
    data: *Channel,
    /// The client sent SSH_MSG_CHANNEL_EOF: no more data on this channel.
    eof: *Channel,
    /// The client closed the channel (our CLOSE is already sent). The
    /// pointer stays valid until the next `next` call.
    closed: *Channel,
    /// SSH_MSG_DISCONNECT, or the stream ended. Every later `next` returns
    /// it again.
    disconnected,
};

/// A global or channel request. `kind` and `payload` (the type-specific
/// bytes after `want_reply`) are valid until the next `next` call.
pub const Request = struct {
    conn: *ServerConn,
    seq: u64,
    /// The channel the request is for; `null` for a global request.
    channel: ?*Channel,
    kind: []const u8,
    want_reply: bool,
    payload: []const u8,

    /// Answer the request (only sent when the client asked for a reply,
    /// Go's `Request.Reply`). `payload` goes into a global
    /// SSH_MSG_REQUEST_SUCCESS (a `tcpip-forward` for port 0 answers the
    /// port: `tcpipForwardReply`); a channel reply carries none.
    pub fn reply(self: Request, ok: bool, payload: []const u8) Error!void {
        const c = self.conn;
        if (c.current_seq != self.seq or c.answered) return error.StaleEvent;
        c.answered = true;
        if (!self.want_reply) return;
        if (self.channel) |ch| {
            if (ch.state.sent_close) return;
            return sendChannelReply(c.t, ch.state.remote_id, ok);
        }
        return c.sendGlobalReply(ok, payload);
    }
};

/// A channel the client wants to open. `kind` and `extra` (the type-specific
/// bytes: host/port of a `direct-tcpip`, the path of a
/// `direct-streamlocal@openssh.com`) are valid until the next `next` call.
pub const NewChannel = struct {
    conn: *ServerConn,
    seq: u64,
    kind: []const u8,
    extra: []const u8,
    sender: u32,
    window: u32,
    max_packet: u32,

    /// SSH_MSG_CHANNEL_OPEN_CONFIRMATION; the channel's later traffic
    /// arrives as events naming it.
    pub fn accept(self: NewChannel) Error!*Channel {
        const c = self.conn;
        if (c.current_seq != self.seq or c.answered) return error.StaleEvent;
        c.answered = true;
        const ch = try c.newChannel(self.kind);
        errdefer c.dropChannel(ch);
        ch.state.remote_id = self.sender;
        ch.state.remote_window = self.window;
        ch.state.remote_max_packet = self.max_packet;
        ch.state.open = true;
        var buf: [32]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try writeHeader(&w, .SSH_MSG_CHANNEL_OPEN_CONFIRMATION, self.sender);
        try writeU32(&w, ch.state.local_id);
        try writeU32(&w, ch.state.local_window);
        try writeU32(&w, ch.state.local_max_packet);
        try c.t.sendPacket(w.buffered());
        return ch;
    }

    /// SSH_MSG_CHANNEL_OPEN_FAILURE with `reason` and `message` (at most 128
    /// bytes of it are sent), Go's `NewChannel.Reject`.
    pub fn reject(self: NewChannel, reason: messages.ChannelOpenFailureReason, message: []const u8) Error!void {
        const c = self.conn;
        if (c.current_seq != self.seq or c.answered) return error.StaleEvent;
        c.answered = true;
        return sendOpenFailure(c.t, self.sender, reason, message);
    }
};

/// Why the client refused a channel we opened (`ServerConn.openChannel`),
/// Go's `OpenChannelError`.
pub const OpenFailure = struct {
    reason: messages.ChannelOpenFailureReason,
    message_buf: [128]u8 = undefined,
    message_len: u8 = 0,

    pub fn message(self: *const OpenFailure) []const u8 {
        return self.message_buf[0..self.message_len];
    }
};

/// One open channel, either direction. Owned by its `ServerConn`.
pub const Channel = struct {
    conn: *ServerConn,
    /// RFC 4254 §5 ids and windows (`remote_*`: the client's side).
    state: connection.ChannelState,
    kind_buf: []u8,
    /// Received and not yet read.
    in: std.ArrayList(u8) = .empty,
    in_head: usize = 0,
    /// Bytes read since the last WINDOW_ADJUST we sent.
    credit: u32 = 0,
    /// The client's answer to our `want_reply` request.
    reply: ?bool = null,
    /// A `.data` event for this channel is queued.
    data_queued: bool = false,
    /// `openChannel` waits for the client's verdict.
    opening: bool = false,
    open_failed: bool = false,
    /// Its `.closed` event was delivered: freed by the next `next`.
    release: bool = false,

    /// The channel type (`session`, `direct-tcpip`, …).
    pub fn kind(self: *const Channel) []const u8 {
        return self.kind_buf;
    }

    /// Received data not yet read.
    pub fn buffered(self: *const Channel) []const u8 {
        return self.in.items[self.in_head..];
    }

    /// The client sent EOF (or closed the channel).
    pub fn gotEof(self: *const Channel) bool {
        return self.state.got_eof or self.state.got_close;
    }

    /// Read up to `buf.len` bytes the client sent; 0 at its EOF (Go's
    /// `Channel.Read`, `io.EOF`). With nothing buffered it reads the
    /// connection until data, EOF or CLOSE arrives on this channel (queuing
    /// whatever else comes). The bytes taken are granted back to the client
    /// as window once half the window is consumed.
    pub fn read(self: *Channel, buf: []u8) Error!usize {
        while (self.in.items.len == self.in_head) {
            if (self.gotEof()) return 0;
            try self.conn.pumpPacket();
        }
        const avail = self.in.items[self.in_head..];
        const n = @min(avail.len, buf.len);
        @memcpy(buf[0..n], avail[0..n]);
        self.in_head += n;
        if (self.in_head == self.in.items.len) {
            self.in.clearRetainingCapacity();
            self.in_head = 0;
        }
        try self.grant(@intCast(n));
        return n;
    }

    /// Re-grant `n` consumed bytes, one WINDOW_ADJUST per half window.
    fn grant(self: *Channel, n: u32) Error!void {
        self.credit += n;
        if (self.state.sent_close or self.state.got_close) return;
        if (self.credit < self.state.local_window_initial / 2) return;
        const add = self.credit;
        self.credit = 0;
        var buf: [16]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try writeHeader(&w, .SSH_MSG_CHANNEL_WINDOW_ADJUST, self.state.remote_id);
        try writeU32(&w, add);
        try self.conn.t.sendPacket(w.buffered());
        self.state.local_window += add;
    }

    /// Send `data` as CHANNEL_DATA (stdout of a session), honouring the
    /// client's window and maximum packet size; blocks reading the
    /// connection while the window is shut. `error.ChannelClosed` once the
    /// client closed the channel or we sent EOF.
    pub fn write(self: *Channel, data: []const u8) Error!void {
        return self.writeKind(data, null);
    }

    /// Send `data` as CHANNEL_EXTENDED_DATA `stderr` (Go's `Stderr()`).
    pub fn writeStderr(self: *Channel, data: []const u8) Error!void {
        return self.writeKind(data, messages.extended_data_stderr);
    }

    /// Send `data` as CHANNEL_EXTENDED_DATA with type `code`.
    pub fn writeExtended(self: *Channel, code: u32, data: []const u8) Error!void {
        return self.writeKind(data, code);
    }

    fn writeKind(self: *Channel, data: []const u8, code: ?u32) Error!void {
        const t = self.conn.t;
        var rest = data;
        while (rest.len > 0) {
            if (!self.state.open or self.state.sent_eof or self.state.sent_close or self.state.got_close)
                return error.ChannelClosed;
            if (self.state.remote_window == 0) {
                try t.flush();
                try self.conn.pumpPacket();
                continue;
            }
            const limit = @min(@min(self.state.remote_max_packet, connection.max_send_chunk), self.state.remote_window);
            const n = @min(@as(usize, limit), rest.len);
            var buf: [connection.max_send_chunk + 64]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buf);
            if (code) |x| {
                try writeHeader(&w, .SSH_MSG_CHANNEL_EXTENDED_DATA, self.state.remote_id);
                try writeU32(&w, x);
            } else try writeHeader(&w, .SSH_MSG_CHANNEL_DATA, self.state.remote_id);
            try messages.writeString(&w, rest[0..n]);
            try t.sendPacketUnflushed(w.buffered());
            self.state.remote_window -= @intCast(n);
            rest = rest[n..];
        }
        try t.flush();
    }

    /// SSH_MSG_CHANNEL_EOF (Go's `CloseWrite`). Idempotent.
    pub fn closeWrite(self: *Channel) Error!void {
        if (self.state.sent_eof or self.state.sent_close) return;
        try self.sendBare(.SSH_MSG_CHANNEL_EOF);
        self.state.sent_eof = true;
    }

    /// SSH_MSG_CHANNEL_CLOSE (Go's `Close`). The channel stays until the
    /// client's CLOSE (its `.closed` event). Idempotent.
    pub fn close(self: *Channel) Error!void {
        if (self.state.sent_close) return;
        try self.sendBare(.SSH_MSG_CHANNEL_CLOSE);
        self.state.sent_close = true;
    }

    fn sendBare(self: *Channel, mt: MT) Error!void {
        var buf: [8]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try writeHeader(&w, mt, self.state.remote_id);
        try self.conn.t.sendPacket(w.buffered());
    }

    /// SSH_MSG_CHANNEL_REQUEST to the client (Go's `Channel.SendRequest`):
    /// with `want_reply` it waits for SUCCESS (true) or FAILURE (false);
    /// without, it returns true once sent.
    pub fn sendRequest(self: *Channel, name: []const u8, want_reply: bool, payload: []const u8) Error!bool {
        if (!self.state.open or self.state.sent_close or self.state.got_close) return error.ChannelClosed;
        const gpa = self.conn.gpa;
        const buf = try gpa.alloc(u8, 64 + name.len + payload.len);
        defer gpa.free(buf);
        var w: std.Io.Writer = .fixed(buf);
        try writeHeader(&w, .SSH_MSG_CHANNEL_REQUEST, self.state.remote_id);
        try messages.writeString(&w, name);
        try w.writeByte(@intFromBool(want_reply));
        try w.writeAll(payload);
        self.reply = null;
        try self.conn.t.sendPacket(w.buffered());
        if (!want_reply) return true;
        while (self.reply == null) {
            if (self.state.got_close) return error.ChannelClosed;
            try self.conn.pumpPacket();
        }
        return self.reply.?;
    }

    /// §6.10 `exit-status`, then EOF and CLOSE: how a session's command
    /// ends.
    pub fn exit(self: *Channel, status: u32) Error!void {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, status, .big);
        _ = try self.sendRequest("exit-status", false, &b);
        try self.closeWrite();
        try self.close();
    }

    /// §6.10 `exit-signal` (signal name without "SIG": "TERM", "KILL", …),
    /// then EOF and CLOSE.
    pub fn exitSignal(self: *Channel, signal: []const u8, core_dumped: bool, message: []const u8) Error!void {
        const gpa = self.conn.gpa;
        const buf = try gpa.alloc(u8, 16 + signal.len + message.len);
        defer gpa.free(buf);
        var w: std.Io.Writer = .fixed(buf);
        try messages.writeString(&w, signal);
        try w.writeByte(@intFromBool(core_dumped));
        try messages.writeString(&w, message);
        try messages.writeString(&w, "");
        _ = try self.sendRequest("exit-signal", false, w.buffered());
        try self.closeWrite();
        try self.close();
    }
};

const Queued = struct {
    ev: Event,
    seq: u64,
    /// Owns the bytes the event's slices point into (may be empty).
    buf: []u8,
};

/// An authenticated server connection (Go's `ServerConn` plus the two Go
/// channels `NewServerConn` returns).
pub const ServerConn = struct {
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    opts: Options,
    /// Who logged in and what authentication granted (Go's
    /// `Conn.User()` / `ServerConn.Permissions`).
    auth: userauth.AuthResult,
    scratch: []u8,
    channels: std.ArrayList(*Channel) = .empty,
    queue: std.ArrayList(Queued) = .empty,
    queue_head: usize = 0,
    /// The event `next` returned last.
    current: ?Queued = null,
    current_seq: u64 = 0,
    /// Whether `current` needs no (more) answer.
    answered: bool = true,
    seq: u64 = 0,
    next_id: u32 = 0,
    disconnected: bool = false,
    /// Answer every global request with REQUEST_FAILURE as it comes, instead
    /// of keeping it for `next`. For an application that calls no `next` for
    /// a while, because it serves one channel: a client that sends
    /// `keepalive@openssh.com` hangs up when nobody answers, and what is kept
    /// is bounded (`Options.max_pending_events`). Without effect while an
    /// earlier global request still waits for its reply: replies carry no
    /// number and go out in order (RFC 4254 §4).
    refuse_global_requests: bool = false,
    global_reply: ?bool = null,
    /// Why the last `openChannel` failed.
    last_open_failure: ?OpenFailure = null,

    /// Serve the connection protocol on `t`, which completed the server
    /// handshake and `userauth.serveUserauth` (whose result `auth` is; it is
    /// copied).
    pub fn init(t: *transport.Transport, gpa: std.mem.Allocator, auth: *const userauth.AuthResult, opts: Options) std.mem.Allocator.Error!ServerConn {
        return .{ .t = t, .gpa = gpa, .opts = opts, .auth = auth.*, .scratch = try gpa.alloc(u8, scratch_len) };
    }

    /// Free every channel and queued event (without telling the client).
    pub fn deinit(self: *ServerConn) void {
        if (self.current) |q| self.gpa.free(q.buf);
        for (self.queue.items[self.queue_head..]) |q| self.gpa.free(q.buf);
        self.queue.deinit(self.gpa);
        for (self.channels.items) |ch| freeChannel(self.gpa, ch);
        self.channels.deinit(self.gpa);
        self.gpa.free(self.scratch);
        self.* = undefined;
    }

    /// The authenticated user (Go's `Conn.User()`).
    pub fn user(self: *const ServerConn) []const u8 {
        return self.auth.user();
    }

    /// What authentication granted: critical options, extensions, `extra`
    /// (Go's `ServerConn.Permissions`).
    pub fn permissions(self: *const ServerConn) userauth.Permissions {
        return self.auth.permissions;
    }

    /// The next event. First answers the previous one if the application
    /// did not (see the file comment) and frees a channel whose `.closed`
    /// event was the previous one.
    pub fn next(self: *ServerConn) Error!Event {
        try self.finishCurrent();
        while (self.queue_head == self.queue.items.len) {
            if (self.disconnected) return .disconnected;
            self.pumpPacket() catch |e| {
                if (self.disconnected) continue;
                return e;
            };
        }
        const q = self.queue.items[self.queue_head];
        self.queue_head += 1;
        if (self.queue_head == self.queue.items.len) {
            self.queue.clearRetainingCapacity();
            self.queue_head = 0;
        }
        self.current = q;
        self.current_seq = q.seq;
        self.answered = switch (q.ev) {
            .new_channel => false,
            .global_request, .channel_request => false,
            else => true,
        };
        switch (q.ev) {
            .data => |ch| ch.data_queued = false,
            .closed => |ch| ch.release = true,
            else => {},
        }
        return q.ev;
    }

    fn finishCurrent(self: *ServerConn) Error!void {
        const q = self.current orelse return;
        self.current = null;
        defer self.gpa.free(q.buf);
        if (!self.answered) {
            self.answered = true;
            switch (q.ev) {
                .new_channel => |nc| try sendOpenFailure(self.t, nc.sender, .administratively_prohibited, "channel not accepted"),
                .global_request => |r| if (r.want_reply) try self.sendGlobalReply(false, ""),
                .channel_request => |r| if (r.want_reply and !r.channel.?.state.sent_close)
                    try sendChannelReply(self.t, r.channel.?.state.remote_id, false),
                else => {},
            }
        }
        if (q.ev == .closed) self.dropChannel(q.ev.closed);
    }

    /// Open a channel towards the client (Go's `Conn.OpenChannel`):
    /// `forwarded-tcpip` (`forwardedTcpipExtra`) for a remote forward we
    /// granted, `forwarded-streamlocal@openssh.com`, … . Waits for the
    /// client's verdict; a refusal is `error.ChannelOpenFailed` with the
    /// reason in `last_open_failure`.
    pub fn openChannel(self: *ServerConn, kind: []const u8, extra: []const u8) Error!*Channel {
        const ch = try self.newChannel(kind);
        ch.opening = true;
        {
            errdefer self.dropChannel(ch);
            const buf = try self.gpa.alloc(u8, 64 + kind.len + extra.len);
            defer self.gpa.free(buf);
            var w: std.Io.Writer = .fixed(buf);
            try w.writeByte(@backingInt(MT.SSH_MSG_CHANNEL_OPEN));
            try messages.writeString(&w, kind);
            try writeU32(&w, ch.state.local_id);
            try writeU32(&w, ch.state.local_window);
            try writeU32(&w, ch.state.local_max_packet);
            try w.writeAll(extra);
            try self.t.sendPacket(w.buffered());
        }
        while (ch.opening) {
            self.pumpPacket() catch |e| {
                // Never confirmed: no event can name it yet.
                if (ch.opening) self.dropChannel(ch);
                return e;
            };
        }
        if (ch.open_failed) {
            self.dropChannel(ch);
            return error.ChannelOpenFailed;
        }
        return ch;
    }

    /// A global request to the client (Go's `Conn.SendRequest`): with
    /// `want_reply` it waits for REQUEST_SUCCESS (true) or _FAILURE (false).
    pub fn sendRequest(self: *ServerConn, name: []const u8, want_reply: bool, payload: []const u8) Error!bool {
        const buf = try self.gpa.alloc(u8, 16 + name.len + payload.len);
        defer self.gpa.free(buf);
        var w: std.Io.Writer = .fixed(buf);
        try w.writeByte(@backingInt(MT.SSH_MSG_GLOBAL_REQUEST));
        try messages.writeString(&w, name);
        try w.writeByte(@intFromBool(want_reply));
        try w.writeAll(payload);
        self.global_reply = null;
        try self.t.sendPacket(w.buffered());
        if (!want_reply) return true;
        while (self.global_reply == null) try self.pumpPacket();
        return self.global_reply.?;
    }

    fn sendGlobalReply(self: *ServerConn, ok: bool, payload: []const u8) Error!void {
        if (!ok) return self.t.sendPacket(&.{@backingInt(MT.SSH_MSG_REQUEST_FAILURE)});
        var buf: [64]u8 = undefined;
        if (payload.len > buf.len - 1) return error.PacketTooLarge;
        buf[0] = @backingInt(MT.SSH_MSG_REQUEST_SUCCESS);
        @memcpy(buf[1..][0..payload.len], payload);
        return self.t.sendPacket(buf[0 .. 1 + payload.len]);
    }

    fn newChannel(self: *ServerConn, kind: []const u8) Error!*Channel {
        try self.channels.ensureUnusedCapacity(self.gpa, 1);
        const kb = try self.gpa.dupe(u8, kind);
        errdefer self.gpa.free(kb);
        const ch = try self.gpa.create(Channel);
        ch.* = .{ .conn = self, .kind_buf = kb, .state = .{
            .local_id = self.next_id,
            .local_window = self.opts.window_size,
            .local_window_initial = self.opts.window_size,
            .local_max_packet = self.opts.max_packet_size,
        } };
        self.next_id +%= 1;
        self.channels.appendAssumeCapacity(ch);
        return ch;
    }

    fn dropChannel(self: *ServerConn, ch: *Channel) void {
        for (self.channels.items, 0..) |x, i| if (x == ch) {
            _ = self.channels.swapRemove(i);
            break;
        };
        freeChannel(self.gpa, ch);
    }

    fn find(self: *ServerConn, local_id: u32) ?*Channel {
        for (self.channels.items) |ch| if (ch.state.local_id == local_id) return ch;
        return null;
    }

    /// A global request given out or queued waits for its reply.
    fn owesGlobalReply(self: *const ServerConn) bool {
        if (self.current) |q| if (!self.answered and q.ev == .global_request and q.ev.global_request.want_reply) return true;
        for (self.queue.items[self.queue_head..]) |q| if (q.ev == .global_request and q.ev.global_request.want_reply) return true;
        return false;
    }

    /// Opens of the client queued or given out and not answered: each can
    /// still become a channel (`NewChannel.accept`), so each has its place
    /// in `Options.max_channels`.
    fn opensWaiting(self: *const ServerConn) usize {
        var n: usize = 0;
        if (self.current) |q| {
            if (!self.answered and q.ev == .new_channel) n += 1;
        }
        for (self.queue.items[self.queue_head..]) |q| {
            if (q.ev == .new_channel) n += 1;
        }
        return n;
    }

    /// Queue `ev`, which points into `buf` (handed over, freed with it).
    fn enqueue(self: *ServerConn, ev: Event, buf: []u8) Error!void {
        errdefer self.gpa.free(buf);
        if (self.queue.items.len - self.queue_head >= self.opts.max_pending_events) return error.TooManyPendingEvents;
        self.seq += 1;
        try self.queue.append(self.gpa, .{ .ev = ev, .seq = self.seq, .buf = buf });
    }

    /// Read and apply one packet, one of the transport's own included
    /// (`Transport.recvSome`): data goes to its channel, events are queued for
    /// `next`. The seam for a caller that shares the connection under a lock.
    // secret-api-ok: channel layer; it reaches the Transport only through recvSome, which runs under record_burn (readPacket), and holds no key material itself.
    pub fn pumpPacket(self: *ServerConn) Error!void {
        if (self.disconnected) return error.ChannelClosed;
        const pkt = self.t.recvSome(self.scratch) catch |e| {
            if (hungUp(e)) {
                self.disconnected = true;
                return error.ChannelClosed;
            }
            return e;
        } orelse return;
        return self.dispatch(pkt.payload);
    }

    fn dispatch(self: *ServerConn, payload: []const u8) Error!void {
        const n: u8 = if (payload.len == 0) 0 else payload[0];
        // RFC 4252 §5.1: authentication requests after success are ignored.
        if (n >= 50 and n <= 79) return;
        const mt: MT = @fromBackingInt(n);
        var c = Cursor{ .b = if (payload.len == 0) payload else payload[1..] };
        switch (mt) {
            .SSH_MSG_DISCONNECT => self.disconnected = true,
            .SSH_MSG_GLOBAL_REQUEST => {
                const kind = try c.string();
                const want_reply = try c.boolean();
                if (self.refuse_global_requests and !self.owesGlobalReply()) {
                    if (want_reply) try self.sendGlobalReply(false, "");
                    return;
                }
                const buf = try self.gpa.dupe(u8, payload);
                try self.enqueue(.{ .global_request = .{
                    .conn = self,
                    .seq = self.seq + 1,
                    .channel = null,
                    .kind = rebase(buf, payload, kind),
                    .want_reply = want_reply,
                    .payload = buf[1 + c.i ..],
                } }, buf);
            },
            .SSH_MSG_REQUEST_SUCCESS => self.global_reply = true,
            .SSH_MSG_REQUEST_FAILURE => self.global_reply = false,
            .SSH_MSG_CHANNEL_OPEN => {
                const kind = try c.string();
                const sender = try c.uint32();
                const window = try c.uint32();
                const max_packet = try c.uint32();
                if (max_packet == 0) return sendOpenFailure(self.t, sender, .connect_failed, "zero maximum packet size");
                if (self.channels.items.len + self.opensWaiting() >= self.opts.max_channels)
                    return sendOpenFailure(self.t, sender, .resource_shortage, "too many channels");
                const buf = try self.gpa.dupe(u8, payload);
                try self.enqueue(.{ .new_channel = .{
                    .conn = self,
                    .seq = self.seq + 1,
                    .kind = rebase(buf, payload, kind),
                    .extra = buf[1 + c.i ..],
                    .sender = sender,
                    .window = window,
                    .max_packet = max_packet,
                } }, buf);
            },
            .SSH_MSG_CHANNEL_OPEN_CONFIRMATION => {
                const ch = self.find(try c.uint32()) orelse return error.ProtocolError;
                if (!ch.opening) return error.ProtocolError;
                ch.state.remote_id = try c.uint32();
                ch.state.remote_window = try c.uint32();
                ch.state.remote_max_packet = try c.uint32();
                ch.opening = false;
                if (ch.state.remote_max_packet == 0) {
                    ch.open_failed = true;
                    self.last_open_failure = .{ .reason = .connect_failed };
                    return;
                }
                ch.state.open = true;
            },
            .SSH_MSG_CHANNEL_OPEN_FAILURE => {
                const ch = self.find(try c.uint32()) orelse return error.ProtocolError;
                if (!ch.opening) return error.ProtocolError;
                var f: OpenFailure = .{ .reason = @fromBackingInt(try c.uint32()) };
                const text = c.string() catch "";
                f.message_len = @intCast(@min(text.len, f.message_buf.len));
                @memcpy(f.message_buf[0..f.message_len], text[0..f.message_len]);
                self.last_open_failure = f;
                ch.opening = false;
                ch.open_failed = true;
            },
            .SSH_MSG_CHANNEL_WINDOW_ADJUST,
            .SSH_MSG_CHANNEL_DATA,
            .SSH_MSG_CHANNEL_EXTENDED_DATA,
            .SSH_MSG_CHANNEL_EOF,
            .SSH_MSG_CHANNEL_CLOSE,
            .SSH_MSG_CHANNEL_REQUEST,
            .SSH_MSG_CHANNEL_SUCCESS,
            .SSH_MSG_CHANNEL_FAILURE,
            => {
                const ch = self.find(try c.uint32()) orelse return error.ChannelClosed;
                if (!ch.state.open or ch.state.got_close) return error.ChannelClosed;
                // §5.3: after our CLOSE only the client's CLOSE still counts.
                if (ch.state.sent_close and mt != .SSH_MSG_CHANNEL_CLOSE) return;
                return self.channelMessage(ch, mt, payload, &c);
            },
            else => return error.ProtocolError,
        }
    }

    fn channelMessage(self: *ServerConn, ch: *Channel, mt: MT, payload: []const u8, c: *Cursor) Error!void {
        switch (mt) {
            .SSH_MSG_CHANNEL_WINDOW_ADJUST => ch.state.remote_window +|= try c.uint32(),
            .SSH_MSG_CHANNEL_DATA, .SSH_MSG_CHANNEL_EXTENDED_DATA => {
                if (mt == .SSH_MSG_CHANNEL_EXTENDED_DATA) _ = try c.uint32();
                const data = try c.string();
                if (data.len > ch.state.local_max_packet) return error.PacketTooLarge;
                if (data.len > ch.state.local_window) return error.WindowOverrun;
                ch.state.local_window -= @intCast(data.len);
                if (mt == .SSH_MSG_CHANNEL_EXTENDED_DATA) return ch.grant(@intCast(data.len));
                try ch.in.appendSlice(self.gpa, data);
                if (!ch.data_queued) {
                    try self.enqueue(.{ .data = ch }, &.{});
                    ch.data_queued = true;
                }
            },
            .SSH_MSG_CHANNEL_EOF => {
                ch.state.got_eof = true;
                try self.enqueue(.{ .eof = ch }, &.{});
            },
            .SSH_MSG_CHANNEL_CLOSE => {
                ch.state.got_close = true;
                if (!ch.state.sent_close) {
                    var buf: [8]u8 = undefined;
                    var w: std.Io.Writer = .fixed(&buf);
                    try writeHeader(&w, .SSH_MSG_CHANNEL_CLOSE, ch.state.remote_id);
                    try self.t.sendPacket(w.buffered());
                    ch.state.sent_close = true;
                }
                try self.enqueue(.{ .closed = ch }, &.{});
            },
            .SSH_MSG_CHANNEL_REQUEST => {
                const kind = try c.string();
                const want_reply = try c.boolean();
                const buf = try self.gpa.dupe(u8, payload);
                try self.enqueue(.{ .channel_request = .{
                    .conn = self,
                    .seq = self.seq + 1,
                    .channel = ch,
                    .kind = rebase(buf, payload, kind),
                    .want_reply = want_reply,
                    .payload = buf[1 + c.i ..],
                } }, buf);
            },
            .SSH_MSG_CHANNEL_SUCCESS => ch.reply = true,
            .SSH_MSG_CHANNEL_FAILURE => ch.reply = false,
            else => unreachable,
        }
    }
};

/// Go's `NewServerConn` after the handshake: run `userauth.serveUserauth`
/// on `t` (a transport that completed `server.serverHandshake`/`accept`)
/// and serve the connection protocol for the user it authenticated.
pub fn newServerConn(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    auth_config: userauth.AuthConfig,
    opts: Options,
) (userauth.UserauthError || Error)!ServerConn {
    const auth = try userauth.serveUserauth(t, gpa, auth_config);
    return ServerConn.init(t, gpa, &auth, opts);
}

/// `part` (a slice of `orig`) at the same offset in `copy`, a copy of `orig`.
fn rebase(copy: []const u8, orig: []const u8, part: []const u8) []const u8 {
    const off = @intFromPtr(part.ptr) - @intFromPtr(orig.ptr);
    return copy[off..][0..part.len];
}

fn freeChannel(gpa: std.mem.Allocator, ch: *Channel) void {
    ch.in.deinit(gpa);
    gpa.free(ch.kind_buf);
    gpa.destroy(ch);
}

/// Packet scratch (as `connection`'s): above the advertised maximum packet
/// size plus framing.
const scratch_len = 128 * 1024;

fn hungUp(e: anyerror) bool {
    return e == error.EndOfStream or e == error.ReadFailed or e == error.WriteFailed or
        e == error.PeerDisconnected;
}

fn writeHeader(w: *std.Io.Writer, mt: MT, recipient: u32) std.Io.Writer.Error!void {
    try w.writeByte(@backingInt(mt));
    try writeU32(w, recipient);
}

fn writeU32(w: *std.Io.Writer, v: u32) std.Io.Writer.Error!void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .big);
    try w.writeAll(&b);
}

fn sendChannelReply(t: *transport.Transport, recipient: u32, ok: bool) Error!void {
    var buf: [8]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeHeader(&w, if (ok) .SSH_MSG_CHANNEL_SUCCESS else .SSH_MSG_CHANNEL_FAILURE, recipient);
    return t.sendPacket(w.buffered());
}

fn sendOpenFailure(t: *transport.Transport, sender: u32, reason: messages.ChannelOpenFailureReason, message: []const u8) Error!void {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeHeader(&w, .SSH_MSG_CHANNEL_OPEN_FAILURE, sender);
    try writeU32(&w, @backingInt(reason));
    try messages.writeString(&w, message[0..@min(message.len, 128)]);
    try messages.writeString(&w, "");
    return t.sendPacket(w.buffered());
}

// ── payload decoders and encoders (Go's `ssh.Unmarshal` into its structs) ──

/// The single `string` of an `exec` (command), `subsystem` (name) or
/// `signal` (name) request.
pub fn stringPayload(payload: []const u8) Error![]const u8 {
    var c = Cursor{ .b = payload };
    return c.string();
}

/// §6.2 `pty-req`.
pub const PtyRequest = struct {
    term: []const u8,
    cols: u32,
    rows: u32,
    width_px: u32,
    height_px: u32,
    /// Encoded terminal modes (§8).
    modes: []const u8,

    pub fn parse(payload: []const u8) Error!PtyRequest {
        var c = Cursor{ .b = payload };
        return .{
            .term = try c.string(),
            .cols = try c.uint32(),
            .rows = try c.uint32(),
            .width_px = try c.uint32(),
            .height_px = try c.uint32(),
            .modes = try c.string(),
        };
    }
};

/// §6.4 `env`.
pub const EnvRequest = struct {
    name: []const u8,
    value: []const u8,

    pub fn parse(payload: []const u8) Error!EnvRequest {
        var c = Cursor{ .b = payload };
        return .{ .name = try c.string(), .value = try c.string() };
    }
};

/// §6.7 `window-change`.
pub const WindowChange = struct {
    cols: u32,
    rows: u32,
    width_px: u32,
    height_px: u32,

    pub fn parse(payload: []const u8) Error!WindowChange {
        var c = Cursor{ .b = payload };
        return .{ .cols = try c.uint32(), .rows = try c.uint32(), .width_px = try c.uint32(), .height_px = try c.uint32() };
    }
};

/// §7.2 `direct-tcpip` channel-open data (`ssh -L` / `-W`).
pub const DirectTcpip = struct {
    host: []const u8,
    port: u32,
    originator_host: []const u8,
    originator_port: u32,

    pub fn parse(extra: []const u8) Error!DirectTcpip {
        var c = Cursor{ .b = extra };
        return .{ .host = try c.string(), .port = try c.uint32(), .originator_host = try c.string(), .originator_port = try c.uint32() };
    }
};

/// §7.1 `tcpip-forward` / `cancel-tcpip-forward` request data (`ssh -R`).
pub const TcpipForward = struct {
    bind_address: []const u8,
    port: u32,

    pub fn parse(payload: []const u8) Error!TcpipForward {
        var c = Cursor{ .b = payload };
        return .{ .bind_address = try c.string(), .port = try c.uint32() };
    }
};

/// The REQUEST_SUCCESS payload of a `tcpip-forward` that asked for port 0
/// (§7.1: the port bound), into `buf`.
pub fn tcpipForwardReply(buf: *[4]u8, port: u32) []const u8 {
    std.mem.writeInt(u32, buf, port, .big);
    return buf;
}

/// §7.2 `forwarded-tcpip` channel-open data for `ServerConn.openChannel`,
/// into `buf` (needs 16 + both address lengths).
pub fn forwardedTcpipExtra(buf: []u8, connected_address: []const u8, connected_port: u32, originator_address: []const u8, originator_port: u32) Error![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try messages.writeString(&w, connected_address);
    try writeU32(&w, connected_port);
    try messages.writeString(&w, originator_address);
    try writeU32(&w, originator_port);
    return w.buffered();
}

/// OpenSSH `direct-streamlocal@openssh.com` channel-open data (`PROTOCOL`
/// §2.4, `ssh -L …:/remote.sock`, `ssh -W /remote.sock`): the Unix socket
/// the client wants connected.
pub const DirectStreamlocal = struct {
    socket_path: []const u8,

    pub fn parse(extra: []const u8) Error!DirectStreamlocal {
        var c = Cursor{ .b = extra };
        const path = try c.string();
        _ = try c.string(); // reserved
        _ = try c.uint32(); // reserved
        return .{ .socket_path = path };
    }
};

/// OpenSSH `streamlocal-forward@openssh.com` /
/// `cancel-streamlocal-forward@openssh.com` request data (`PROTOCOL` §2.4,
/// `ssh -R /remote.sock:…`): the Unix socket to listen on. A granted forward
/// is answered with no payload.
pub const StreamlocalForward = struct {
    socket_path: []const u8,

    pub fn parse(payload: []const u8) Error!StreamlocalForward {
        var c = Cursor{ .b = payload };
        return .{ .socket_path = try c.string() };
    }
};

/// OpenSSH `forwarded-streamlocal@openssh.com` channel-open data for
/// `ServerConn.openChannel` (`PROTOCOL` §2.4: the socket path the forward
/// was requested for, then a reserved string), into `buf` (needs 8 + the
/// path's length).
pub fn forwardedStreamlocalExtra(buf: []u8, socket_path: []const u8) Error![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try messages.writeString(&w, socket_path);
    try messages.writeString(&w, "");
    return w.buffered();
}

// ── tests ──────────────────────────────────────────────────────────────────

const testing = std.testing;

const Item = union(enum) { b: u8, u: u32, s: []const u8, raw: []const u8 };

/// One wire message built from `items`, allocated in `a`.
fn msg(a: std.mem.Allocator, items: []const Item) ![]const u8 {
    var l: std.ArrayList(u8) = .empty;
    for (items) |it| switch (it) {
        .b => |v| try l.append(a, v),
        .u => |v| {
            var b: [4]u8 = undefined;
            std.mem.writeInt(u32, &b, v, .big);
            try l.appendSlice(a, &b);
        },
        .s => |v| {
            var b: [4]u8 = undefined;
            std.mem.writeInt(u32, &b, @intCast(v.len), .big);
            try l.appendSlice(a, &b);
            try l.appendSlice(a, v);
        },
        .raw => |v| try l.appendSlice(a, v),
    };
    return l.items;
}

fn ty(m: MT) Item {
    return .{ .b = @backingInt(m) };
}

/// The client half as canned plaintext packets; what the server sends lands
/// in `sink`. The transport never ran a key exchange (plaintext both ways).
const Harness = struct {
    arena: std.heap.ArenaAllocator,
    wire: []u8 = &.{},
    r: std.Io.Reader = undefined,
    sink_buf: [64 * 1024]u8 = undefined,
    sink: std.Io.Writer = undefined,
    t: transport.Transport = undefined,
    conn: ServerConn = undefined,

    fn init(h: *Harness, payloads: []const []const u8, opts: Options) !void {
        const a = h.arena.allocator();
        h.wire = try a.alloc(u8, 64 * 1024);
        var w: std.Io.Writer = .fixed(h.wire);
        var cs: transport.CipherState = .plaintext;
        for (payloads) |p| try transport.writePacket(&w, &cs, .os, p);
        h.r = .fixed(w.buffered());
        h.sink = .fixed(&h.sink_buf);
        h.t = transport.Transport.init(&h.r, &h.sink);
        var auth: userauth.AuthResult = .{};
        @memcpy(auth.user_buf[0..5], "alice");
        auth.user_len = 5;
        h.conn = try ServerConn.init(&h.t, testing.allocator, &auth, opts);
    }

    fn deinit(h: *Harness) void {
        h.conn.deinit();
        h.arena.deinit();
    }

    /// Every payload the server sent, in order.
    fn sent(h: *Harness) ![][]const u8 {
        const a = h.arena.allocator();
        var r: std.Io.Reader = .fixed(h.sink.buffered());
        var cs: transport.CipherState = .plaintext;
        var out: std.ArrayList([]const u8) = .empty;
        while (r.seek < r.end) {
            const buf = try a.alloc(u8, 40 * 1024);
            const p = try transport.readPacket(&r, &cs, buf);
            try out.append(a, p.payload);
        }
        return out.items;
    }
};

fn harness() Harness {
    return .{ .arena = .init(testing.allocator) };
}

fn expectMsg(a: std.mem.Allocator, got: []const u8, items: []const Item) !void {
    try testing.expectEqualSlices(u8, try msg(a, items), got);
}

test "serverconn: a session channel driven by the application (open, exec, stdin, output, exit-status)" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_OPEN), .{ .s = "session" }, .{ .u = 7 }, .{ .u = 1 << 20 }, .{ .u = 32768 } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_REQUEST), .{ .u = 0 }, .{ .s = "exec" }, .{ .b = 1 }, .{ .s = "upper" } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_DATA), .{ .u = 0 }, .{ .s = "abc" } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_EOF), .{ .u = 0 } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_CLOSE), .{ .u = 0 } }),
    }, .{});
    const c = &h.conn;
    try testing.expectEqualStrings("alice", c.user());

    const nc = (try c.next()).new_channel;
    try testing.expectEqualStrings("session", nc.kind);
    try testing.expectEqual(@as(u32, 7), nc.sender);
    const ch = try nc.accept();
    try testing.expectEqualStrings("session", ch.kind());

    const req = (try c.next()).channel_request;
    try testing.expectEqual(ch, req.channel.?);
    try testing.expectEqualStrings("exec", req.kind);
    try testing.expect(req.want_reply);
    try testing.expectEqualStrings("upper", try stringPayload(req.payload));
    try req.reply(true, "");

    try testing.expectEqual(ch, (try c.next()).data);
    try testing.expectEqualStrings("abc", ch.buffered());
    var buf: [16]u8 = undefined;
    try testing.expectEqual(@as(usize, 3), try ch.read(&buf));
    try testing.expectEqualStrings("abc", buf[0..3]);
    try testing.expectEqual(ch, (try c.next()).eof);
    try testing.expect(ch.gotEof());
    try testing.expectEqual(@as(usize, 0), try ch.read(&buf));
    try ch.write("ABC");
    try ch.writeStderr("warn");
    try ch.exit(3);
    try testing.expectEqual(ch, (try c.next()).closed);
    try testing.expectEqual(Event.disconnected, try c.next());
    try testing.expectEqual(Event.disconnected, try c.next());

    const out = try h.sent();
    try testing.expectEqual(@as(usize, 7), out.len);
    try expectMsg(a, out[0], &.{ ty(.SSH_MSG_CHANNEL_OPEN_CONFIRMATION), .{ .u = 7 }, .{ .u = 0 }, .{ .u = connection.default_window_size }, .{ .u = connection.default_max_packet_size } });
    try expectMsg(a, out[1], &.{ ty(.SSH_MSG_CHANNEL_SUCCESS), .{ .u = 7 } });
    try expectMsg(a, out[2], &.{ ty(.SSH_MSG_CHANNEL_DATA), .{ .u = 7 }, .{ .s = "ABC" } });
    try expectMsg(a, out[3], &.{ ty(.SSH_MSG_CHANNEL_EXTENDED_DATA), .{ .u = 7 }, .{ .u = 1 }, .{ .s = "warn" } });
    try expectMsg(a, out[4], &.{ ty(.SSH_MSG_CHANNEL_REQUEST), .{ .u = 7 }, .{ .s = "exit-status" }, .{ .b = 0 }, .{ .u = 3 } });
    try expectMsg(a, out[5], &.{ ty(.SSH_MSG_CHANNEL_EOF), .{ .u = 7 } });
    try expectMsg(a, out[6], &.{ ty(.SSH_MSG_CHANNEL_CLOSE), .{ .u = 7 } });
}

test "serverconn: an open or request the application leaves unanswered is refused at the next call" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_OPEN), .{ .s = "x11" }, .{ .u = 3 }, .{ .u = 1000 }, .{ .u = 1000 }, .{ .s = "1.2.3.4" }, .{ .u = 6000 } }),
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "keepalive@openssh.com" }, .{ .b = 1 } }),
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "no-reply-wanted" }, .{ .b = 0 } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_OPEN), .{ .s = "session" }, .{ .u = 4 }, .{ .u = 1000 }, .{ .u = 1000 } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_REQUEST), .{ .u = 0 }, .{ .s = "pty-req" }, .{ .b = 1 }, .{ .s = "xterm" }, .{ .u = 80 }, .{ .u = 24 }, .{ .u = 0 }, .{ .u = 0 }, .{ .s = "\x00" } }),
        try msg(a, &.{ ty(.SSH_MSG_DISCONNECT), .{ .u = 11 }, .{ .s = "bye" }, .{ .s = "" } }),
    }, .{});
    const c = &h.conn;
    const x11 = (try c.next()).new_channel;
    try testing.expectEqualStrings("x11", x11.kind);
    try testing.expectEqual(@as(usize, 15), x11.extra.len);
    const ka = (try c.next()).global_request;
    try testing.expectEqualStrings("keepalive@openssh.com", ka.kind);
    // The x11 open was answered by this `next`: answering it now is stale.
    try testing.expectError(error.StaleEvent, x11.reject(.connect_failed, "late"));
    _ = (try c.next()).global_request;
    _ = try (try c.next()).new_channel.accept();
    const pty = (try c.next()).channel_request;
    const p = try PtyRequest.parse(pty.payload);
    try testing.expectEqualStrings("xterm", p.term);
    try testing.expectEqual(@as(u32, 24), p.rows);
    try testing.expectEqual(Event.disconnected, try c.next());

    const out = try h.sent();
    try testing.expectEqual(@as(usize, 4), out.len);
    try expectMsg(a, out[0], &.{ ty(.SSH_MSG_CHANNEL_OPEN_FAILURE), .{ .u = 3 }, .{ .u = 1 }, .{ .s = "channel not accepted" }, .{ .s = "" } });
    try expectMsg(a, out[1], &.{ty(.SSH_MSG_REQUEST_FAILURE)});
    // The no-reply request got nothing; the session open its confirmation.
    try testing.expectEqual(@as(u8, @backingInt(MT.SSH_MSG_CHANNEL_OPEN_CONFIRMATION)), out[2][0]);
    try expectMsg(a, out[3], &.{ ty(.SSH_MSG_CHANNEL_FAILURE), .{ .u = 4 } });
}

test "serverconn: reject with a reason, global reply with the bound port, stale and double answers" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_OPEN), .{ .s = "direct-tcpip" }, .{ .u = 9 }, .{ .u = 1000 }, .{ .u = 1000 }, .{ .s = "example.org" }, .{ .u = 80 }, .{ .s = "10.0.0.1" }, .{ .u = 5555 } }),
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "tcpip-forward" }, .{ .b = 1 }, .{ .s = "localhost" }, .{ .u = 0 } }),
    }, .{});
    const c = &h.conn;
    const nc = (try c.next()).new_channel;
    const d = try DirectTcpip.parse(nc.extra);
    try testing.expectEqualStrings("example.org", d.host);
    try testing.expectEqual(@as(u32, 80), d.port);
    try testing.expectEqualStrings("10.0.0.1", d.originator_host);
    try testing.expectEqual(@as(u32, 5555), d.originator_port);
    try nc.reject(.connect_failed, "no route");
    try testing.expectError(error.StaleEvent, nc.reject(.connect_failed, "twice"));
    try testing.expectError(error.StaleEvent, nc.accept());

    const req = (try c.next()).global_request;
    const f = try TcpipForward.parse(req.payload);
    try testing.expectEqualStrings("localhost", f.bind_address);
    try testing.expectEqual(@as(u32, 0), f.port);
    var pb: [4]u8 = undefined;
    try req.reply(true, tcpipForwardReply(&pb, 4242));
    try testing.expectError(error.StaleEvent, req.reply(false, ""));

    const out = try h.sent();
    try testing.expectEqual(@as(usize, 2), out.len);
    try expectMsg(a, out[0], &.{ ty(.SSH_MSG_CHANNEL_OPEN_FAILURE), .{ .u = 9 }, .{ .u = 2 }, .{ .s = "no route" }, .{ .s = "" } });
    try expectMsg(a, out[1], &.{ ty(.SSH_MSG_REQUEST_SUCCESS), .{ .u = 4242 } });
}

fn openSession(a: std.mem.Allocator, sender: u32, window: u32, max_packet: u32) ![]const u8 {
    return msg(a, &.{ ty(.SSH_MSG_CHANNEL_OPEN), .{ .s = "session" }, .{ .u = sender }, .{ .u = window }, .{ .u = max_packet } });
}

test "serverconn: data beyond the granted window or the maximum packet size is refused" {
    {
        var h = harness();
        defer h.deinit();
        const a = h.arena.allocator();
        try h.init(&.{
            try openSession(a, 1, 1000, 1000),
            try msg(a, &.{ ty(.SSH_MSG_CHANNEL_DATA), .{ .u = 0 }, .{ .s = "0123456789abcdef" } }),
            try msg(a, &.{ ty(.SSH_MSG_CHANNEL_DATA), .{ .u = 0 }, .{ .s = "x" } }),
        }, .{ .window_size = 16, .max_packet_size = 16 });
        _ = try (try h.conn.next()).new_channel.accept();
        _ = (try h.conn.next()).data; // exactly the window: accepted
        try testing.expectError(error.WindowOverrun, h.conn.next());
    }
    {
        var h = harness();
        defer h.deinit();
        const a = h.arena.allocator();
        try h.init(&.{
            try openSession(a, 1, 1000, 1000),
            try msg(a, &.{ ty(.SSH_MSG_CHANNEL_DATA), .{ .u = 0 }, .{ .s = "012345678" } }),
        }, .{ .window_size = 64, .max_packet_size = 8 });
        _ = try (try h.conn.next()).new_channel.accept();
        try testing.expectError(error.PacketTooLarge, h.conn.next());
    }
}

test "serverconn: pumpPacket comes back after one packet and puts data where read finds it" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try openSession(a, 1, 1000, 1000),
        try msg(a, &.{ty(.SSH_MSG_IGNORE)}),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_DATA), .{ .u = 0 }, .{ .s = "abc" } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_EOF), .{ .u = 0 } }),
    }, .{});
    const ch = try (try h.conn.next()).new_channel.accept();
    try h.conn.pumpPacket();
    try testing.expectEqualStrings("", ch.buffered());
    try h.conn.pumpPacket();
    try testing.expectEqualStrings("abc", ch.buffered());
    try testing.expect(!ch.gotEof());
    try h.conn.pumpPacket();
    try testing.expect(ch.gotEof());
    var buf: [9]u8 = undefined;
    try testing.expectEqualStrings("abc", buf[0..try ch.read(&buf)]);
    try testing.expectError(error.ChannelClosed, h.conn.pumpPacket());
}

test "serverconn: the window is granted back as the application reads, one adjust per half window" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try openSession(a, 2, 1000, 1000),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_DATA), .{ .u = 0 }, .{ .s = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_EXTENDED_DATA), .{ .u = 0 }, .{ .u = 1 }, .{ .s = "eeeeeeeeeeeeeeeeeeee" } }),
    }, .{ .window_size = 64, .max_packet_size = 64 });
    const ch = try (try h.conn.next()).new_channel.accept();
    _ = (try h.conn.next()).data;
    var buf: [64]u8 = undefined;
    try testing.expectEqual(@as(usize, 31), try ch.read(buf[0..31])); // below half: no adjust
    try testing.expectEqual(@as(usize, 1), (try h.sent()).len);
    try testing.expectEqual(@as(usize, 1), try ch.read(buf[0..1])); // 32 = half: adjust 32
    try testing.expectEqual(@as(u32, 64 - 40 + 32), ch.state.local_window);
    // Extended data is counted and dropped: the stream reaches its end
    // (the client hangs up) and the 20 bytes come back as credit.
    try testing.expectEqual(@as(usize, 8), try ch.read(&buf));
    try testing.expectError(error.ChannelClosed, ch.read(&buf));
    try testing.expectEqual(@as(u32, 28), ch.credit);
    const out = try h.sent();
    try testing.expectEqual(@as(usize, 2), out.len);
    try expectMsg(a, out[1], &.{ ty(.SSH_MSG_CHANNEL_WINDOW_ADJUST), .{ .u = 2 }, .{ .u = 32 } });
}

test "serverconn: a write waits for window space and is cut to the client's maximum packet size" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try openSession(a, 5, 4, 3),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_WINDOW_ADJUST), .{ .u = 0 }, .{ .u = 10 } }),
    }, .{});
    const ch = try (try h.conn.next()).new_channel.accept();
    try ch.write("abcdefgh");
    const out = try h.sent();
    try testing.expectEqual(@as(usize, 5), out.len);
    const want = [_][]const u8{ "abc", "d", "efg", "h" };
    for (want, out[1..]) |w, o| try expectMsg(a, o, &.{ ty(.SSH_MSG_CHANNEL_DATA), .{ .u = 5 }, .{ .s = w } });
    try testing.expectEqual(@as(u32, 6), ch.state.remote_window);
    // The client closing the channel ends a write waiting for window.
    try testing.expectError(error.ChannelClosed, ch.write("zzzzzzz"));
}

test "serverconn: channel and connection limits are enforced before the application sees an open" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try openSession(a, 1, 100, 100),
        try openSession(a, 2, 100, 100),
        try openSession(a, 3, 100, 0),
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "a" }, .{ .b = 0 } }),
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "b" }, .{ .b = 0 } }),
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "c" }, .{ .b = 0 } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_DATA), .{ .u = 0 }, .{ .s = "late" } }),
    }, .{ .max_channels = 1, .max_pending_events = 2 });
    const ch = try (try h.conn.next()).new_channel.accept();
    var buf: [8]u8 = undefined;
    // The blocking read queues the three requests: one too many.
    try testing.expectError(error.TooManyPendingEvents, ch.read(&buf));
    const out = try h.sent();
    try testing.expectEqual(@as(usize, 3), out.len);
    try expectMsg(a, out[1], &.{ ty(.SSH_MSG_CHANNEL_OPEN_FAILURE), .{ .u = 2 }, .{ .u = 4 }, .{ .s = "too many channels" }, .{ .s = "" } });
    try expectMsg(a, out[2], &.{ ty(.SSH_MSG_CHANNEL_OPEN_FAILURE), .{ .u = 3 }, .{ .u = 2 }, .{ .s = "zero maximum packet size" }, .{ .s = "" } });
}

test "serverconn: max_channels counts the opens that wait for the application's answer, queued or given out" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try openSession(a, 1, 100, 100),
        try openSession(a, 2, 100, 100),
        try openSession(a, 3, 100, 100),
        try openSession(a, 4, 100, 100),
        try openSession(a, 5, 100, 100),
        try openSession(a, 6, 100, 100),
    }, .{ .max_channels = 2 });
    const c = &h.conn;
    // Three arrive while nobody calls `next`: two wait, the third is refused.
    for (0..3) |_| try c.pumpPacket();
    // One given out and not answered still has its place: the fourth is refused.
    const first = (try c.next()).new_channel;
    try testing.expectEqual(@as(u32, 1), first.sender);
    try c.pumpPacket();
    // A rejected open gives its place back: the fifth waits, the sixth is refused.
    try first.reject(.administratively_prohibited, "no");
    try c.pumpPacket();
    try c.pumpPacket();
    // What the application was given is what it may have.
    for ([_]u32{ 2, 5 }) |sender| {
        const nc = (try c.next()).new_channel;
        try testing.expectEqual(sender, nc.sender);
        _ = try nc.accept();
    }
    try testing.expectEqual(@as(usize, 2), c.channels.items.len);
    try testing.expectEqual(Event.disconnected, try c.next());
    const out = try h.sent();
    try testing.expectEqual(@as(usize, 6), out.len);
    for ([_]usize{ 0, 1, 3 }, [_]u32{ 3, 4, 6 }) |i, sender|
        try expectMsg(a, out[i], &.{ ty(.SSH_MSG_CHANNEL_OPEN_FAILURE), .{ .u = sender }, .{ .u = 4 }, .{ .s = "too many channels" }, .{ .s = "" } });
}

test "serverconn: an event that is no open, queued or given out, takes no place of max_channels" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "one" }, .{ .b = 0 } }),
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "two" }, .{ .b = 0 } }),
        try openSession(a, 1, 100, 100),
    }, .{ .max_channels = 1 });
    const c = &h.conn;
    // One given out and not answered, one that waits, and then the open.
    try testing.expectEqualStrings("one", (try c.next()).global_request.kind);
    try c.pumpPacket();
    try c.pumpPacket();
    try testing.expectEqualStrings("two", (try c.next()).global_request.kind);
    _ = try (try c.next()).new_channel.accept();
    const out = try h.sent();
    try testing.expectEqual(@as(usize, 1), out.len);
    try testing.expectEqual(@backingInt(messages.MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION), out[0][0]);
}

test "serverconn: channels the server opens, requests it sends, and the client's verdicts" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_OPEN_CONFIRMATION), .{ .u = 0 }, .{ .u = 77 }, .{ .u = 500 }, .{ .u = 100 } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_OPEN_FAILURE), .{ .u = 1 }, .{ .u = 2 }, .{ .s = "connect refused" }, .{ .s = "" } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_FAILURE), .{ .u = 0 } }),
        try msg(a, &.{ty(.SSH_MSG_REQUEST_SUCCESS)}),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_OPEN_CONFIRMATION), .{ .u = 2 }, .{ .u = 78 }, .{ .u = 500 }, .{ .u = 0 } }),
    }, .{});
    const c = &h.conn;
    var eb: [64]u8 = undefined;
    const extra = try forwardedTcpipExtra(&eb, "127.0.0.1", 4242, "192.0.2.7", 40000);
    const ch = try c.openChannel("forwarded-tcpip", extra);
    try testing.expectEqual(@as(u32, 77), ch.state.remote_id);
    try testing.expectEqual(@as(u32, 100), ch.state.remote_max_packet);
    try testing.expectError(error.ChannelOpenFailed, c.openChannel("forwarded-tcpip", extra));
    try testing.expectEqual(messages.ChannelOpenFailureReason.connect_failed, c.last_open_failure.?.reason);
    try testing.expectEqualStrings("connect refused", c.last_open_failure.?.message());
    try testing.expect(!try ch.sendRequest("custom@example.org", true, "xy"));
    try testing.expect(try c.sendRequest("hostkeys-00@openssh.com", true, ""));
    // A zero maximum packet size in the confirmation is a refusal.
    try testing.expectError(error.ChannelOpenFailed, c.openChannel("session", ""));
    try testing.expectEqual(@as(usize, 1), c.channels.items.len);

    const out = try h.sent();
    try testing.expectEqual(@as(usize, 5), out.len);
    try expectMsg(a, out[0], &.{ ty(.SSH_MSG_CHANNEL_OPEN), .{ .s = "forwarded-tcpip" }, .{ .u = 0 }, .{ .u = connection.default_window_size }, .{ .u = connection.default_max_packet_size }, .{ .s = "127.0.0.1" }, .{ .u = 4242 }, .{ .s = "192.0.2.7" }, .{ .u = 40000 } });
    try expectMsg(a, out[2], &.{ ty(.SSH_MSG_CHANNEL_REQUEST), .{ .u = 77 }, .{ .s = "custom@example.org" }, .{ .b = 1 }, .{ .raw = "xy" } });
    try expectMsg(a, out[3], &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "hostkeys-00@openssh.com" }, .{ .b = 1 } });
}

test "serverconn: after our CLOSE only the client's CLOSE counts; late auth requests are ignored; unknown messages are not" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try openSession(a, 1, 100, 100),
        try msg(a, &.{ ty(.SSH_MSG_USERAUTH_REQUEST), .{ .s = "alice" }, .{ .s = "ssh-connection" }, .{ .s = "none" } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_DATA), .{ .u = 0 }, .{ .s = "dropped" } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_REQUEST), .{ .u = 0 }, .{ .s = "window-change" }, .{ .b = 0 }, .{ .u = 1 }, .{ .u = 2 }, .{ .u = 3 }, .{ .u = 4 } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_CLOSE), .{ .u = 0 } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_DATA), .{ .u = 0 }, .{ .s = "x" } }),
    }, .{});
    const c = &h.conn;
    const ch = try (try c.next()).new_channel.accept();
    try ch.close();
    try ch.close(); // idempotent
    try testing.expectEqual(ch, (try c.next()).closed);
    try testing.expectEqualStrings("", ch.buffered());
    // The channel is freed by this call; its id is unknown from now on.
    try testing.expectError(error.ChannelClosed, c.next());
    try testing.expectEqual(@as(usize, 0), c.channels.items.len);
    const out = try h.sent();
    try testing.expectEqual(@as(usize, 2), out.len); // confirmation, one CLOSE
}

test "serverconn: an unknown message number is a protocol error" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{try msg(a, &.{ ty(.SSH_MSG_SERVICE_REQUEST), .{ .s = "ssh-userauth" } })}, .{});
    try testing.expectError(error.ProtocolError, h.conn.next());
}

test "serverconn: request payload decoders refuse truncated input" {
    var a_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer a_state.deinit();
    const a = a_state.allocator();
    const env = try EnvRequest.parse(try msg(a, &.{ .{ .s = "LANG" }, .{ .s = "C" } }));
    try testing.expectEqualStrings("LANG", env.name);
    try testing.expectEqualStrings("C", env.value);
    const wc = try WindowChange.parse(try msg(a, &.{ .{ .u = 1 }, .{ .u = 2 }, .{ .u = 3 }, .{ .u = 4 } }));
    try testing.expectEqual(WindowChange{ .cols = 1, .rows = 2, .width_px = 3, .height_px = 4 }, wc);
    try testing.expectError(error.ProtocolError, EnvRequest.parse(try msg(a, &.{.{ .s = "LANG" }})));
    try testing.expectError(error.ProtocolError, WindowChange.parse(try msg(a, &.{ .{ .u = 1 }, .{ .u = 2 }, .{ .u = 3 } })));
    try testing.expectError(error.ProtocolError, PtyRequest.parse(try msg(a, &.{ .{ .s = "xterm" }, .{ .u = 1 } })));
    try testing.expectError(error.ProtocolError, DirectTcpip.parse(try msg(a, &.{ .{ .s = "h" }, .{ .u = 1 }, .{ .s = "o" } })));
    try testing.expectError(error.ProtocolError, TcpipForward.parse(try msg(a, &.{.{ .s = "h" }})));
    try testing.expectError(error.ProtocolError, stringPayload(&.{ 0, 0, 0, 5, 'a' }));
    var small: [8]u8 = undefined;
    try testing.expectError(error.WriteFailed, forwardedTcpipExtra(&small, "127.0.0.1", 1, "", 2));
}

test "serverconn: streamlocal (OpenSSH PROTOCOL 2.4) payloads decode and encode" {
    var a_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer a_state.deinit();
    const a = a_state.allocator();
    const d = try DirectStreamlocal.parse(try msg(a, &.{ .{ .s = "/run/app.sock" }, .{ .s = "" }, .{ .u = 0 } }));
    try testing.expectEqualStrings("/run/app.sock", d.socket_path);
    try testing.expectError(error.ProtocolError, DirectStreamlocal.parse(try msg(a, &.{ .{ .s = "/run/app.sock" }, .{ .s = "" } })));
    const f = try StreamlocalForward.parse(try msg(a, &.{.{ .s = "/tmp/fwd.sock" }}));
    try testing.expectEqualStrings("/tmp/fwd.sock", f.socket_path);
    try testing.expectError(error.ProtocolError, StreamlocalForward.parse(&.{ 0, 0, 0 }));
    var buf: [64]u8 = undefined;
    try testing.expectEqualSlices(u8, try msg(a, &.{ .{ .s = "/tmp/fwd.sock" }, .{ .s = "" } }), try forwardedStreamlocalExtra(&buf, "/tmp/fwd.sock"));
    var small: [10]u8 = undefined;
    try testing.expectError(error.WriteFailed, forwardedStreamlocalExtra(&small, "/tmp/fwd.sock"));
}

test "serverconn: exit-signal is sent before EOF and CLOSE" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{try openSession(a, 6, 100, 100)}, .{});
    const ch = try (try h.conn.next()).new_channel.accept();
    try ch.exitSignal("TERM", true, "terminated");
    try testing.expectError(error.ChannelClosed, ch.write("x"));
    const out = try h.sent();
    try testing.expectEqual(@as(usize, 4), out.len);
    try expectMsg(a, out[1], &.{ ty(.SSH_MSG_CHANNEL_REQUEST), .{ .u = 6 }, .{ .s = "exit-signal" }, .{ .b = 0 }, .{ .s = "TERM" }, .{ .b = 1 }, .{ .s = "terminated" }, .{ .s = "" } });
    try expectMsg(a, out[2], &.{ ty(.SSH_MSG_CHANNEL_EOF), .{ .u = 6 } });
    try expectMsg(a, out[3], &.{ ty(.SSH_MSG_CHANNEL_CLOSE), .{ .u = 6 } });
}

// ── loopback: our client (`connection.Connection`) against a ServerConn ────

const server_mod = @import("server.zig");

const LoopApp = struct {
    session_in: std.ArrayList(u8) = .empty,
    back: std.ArrayList(u8) = .empty,
    fwd: ?*Channel = null,
    exec_seen: bool = false,

    fn deinit(app: *LoopApp) void {
        app.session_in.deinit(testing.allocator);
        app.back.deinit(testing.allocator);
    }

    /// The application side: a session upper-casing its stdin, a
    /// `direct-tcpip` echo, and a remote forward answered with a channel the
    /// server opens back.
    fn serve(app: *LoopApp, c: *ServerConn) !void {
        const gpa = testing.allocator;
        while (true) switch (try c.next()) {
            .new_channel => |nc| {
                if (std.mem.eql(u8, nc.kind, "session")) {
                    _ = try nc.accept();
                } else if (std.mem.eql(u8, nc.kind, "direct-tcpip")) {
                    const d = try DirectTcpip.parse(nc.extra);
                    if (!std.mem.eql(u8, d.host, "echo.invalid") or d.port != 7) return error.WrongTarget;
                    _ = try nc.accept();
                } else if (std.mem.eql(u8, nc.kind, "direct-streamlocal@openssh.com")) {
                    const d = try DirectStreamlocal.parse(nc.extra);
                    if (std.mem.eql(u8, d.socket_path, "/run/echo.sock")) {
                        _ = try nc.accept();
                    } else try nc.reject(.connect_failed, "no such socket");
                } else try nc.reject(.unknown_channel_type, "no");
            },
            .channel_request => |r| {
                const ok = std.mem.eql(u8, r.kind, "exec") and std.mem.eql(u8, try stringPayload(r.payload), "upper");
                if (ok) app.exec_seen = true;
                try r.reply(ok, "");
            },
            .global_request => |r| {
                if (std.mem.eql(u8, r.kind, "cancel-streamlocal-forward@openssh.com")) {
                    try r.reply(std.mem.eql(u8, (try StreamlocalForward.parse(r.payload)).socket_path, "/tmp/fwd.sock"), "");
                    continue;
                }
                if (std.mem.eql(u8, r.kind, "streamlocal-forward@openssh.com")) {
                    const f = try StreamlocalForward.parse(r.payload);
                    try r.reply(true, "");
                    var eb: [64]u8 = undefined;
                    const ch = try c.openChannel("forwarded-streamlocal@openssh.com", try forwardedStreamlocalExtra(&eb, f.socket_path));
                    try ch.write("unix-hello");
                    try ch.closeWrite();
                    app.fwd = ch;
                    continue;
                }
                if (!std.mem.eql(u8, r.kind, "tcpip-forward")) {
                    try r.reply(false, "");
                    continue;
                }
                const f = try TcpipForward.parse(r.payload);
                var pb: [4]u8 = undefined;
                try r.reply(true, if (f.port == 0) tcpipForwardReply(&pb, 4242) else "");
                var eb: [64]u8 = undefined;
                const ch = try c.openChannel("forwarded-tcpip", try forwardedTcpipExtra(&eb, f.bind_address, 4242, "192.0.2.1", 50000));
                try ch.write("hello");
                try ch.closeWrite();
                app.fwd = ch;
            },
            .data => |ch| {
                var buf: [256]u8 = undefined;
                const n = try ch.read(&buf);
                if (std.mem.eql(u8, ch.kind(), "direct-tcpip") or std.mem.eql(u8, ch.kind(), "direct-streamlocal@openssh.com")) {
                    if (n > 0) try ch.write(buf[0..n]);
                } else if (ch == app.fwd) {
                    try app.back.appendSlice(gpa, buf[0..n]);
                } else try app.session_in.appendSlice(gpa, buf[0..n]);
            },
            .eof => |ch| {
                if (std.mem.eql(u8, ch.kind(), "direct-tcpip") or std.mem.eql(u8, ch.kind(), "direct-streamlocal@openssh.com")) {
                    try ch.closeWrite();
                    try ch.close();
                } else if (ch == app.fwd) {
                    try ch.close();
                } else {
                    var buf: [256]u8 = undefined;
                    while (true) {
                        const n = try ch.read(&buf);
                        if (n == 0) break;
                        try app.session_in.appendSlice(gpa, buf[0..n]);
                    }
                    const up = try std.ascii.allocUpperString(gpa, app.session_in.items);
                    defer gpa.free(up);
                    try ch.write(up);
                    try ch.exit(if (app.exec_seen) 0 else 1);
                }
            },
            .closed => |ch| if (ch == app.fwd) {
                app.fwd = null;
            },
            .disconnected => return,
        };
    }
};

const LoopClient = struct {
    port: u16,
    err: ?anyerror = null,
    upper: []u8 = &.{},
    echo: []u8 = &.{},
    hello: []u8 = &.{},
    unix_echo: []u8 = &.{},
    unix_hello: []u8 = &.{},
    unix_path: [64]u8 = undefined,
    unix_path_len: usize = 0,
    refused: bool = false,
    bound: u32 = 0,
    status: ?u32 = null,

    fn run(self: *LoopClient) void {
        self.body() catch |e| {
            self.err = e;
        };
    }

    fn body(self: *LoopClient) !void {
        const gpa = testing.allocator;
        var threaded = std.Io.Threaded.init(gpa, .{});
        defer threaded.deinit();
        const io = threaded.io();
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", self.port);
        const stream = try addr.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var t = try transport.connect(&sr.interface, &sw.interface, gpa, .{ .verifier = .{ .verifyFn = struct {
            fn f(_: *anyopaque, _: transport.HostKeyInfo) transport.HostKeyVerdict {
                return .accept;
            }
        }.f } });
        defer t.deinit();
        var sbuf: [4096]u8 = undefined;
        try t.requestService("ssh-userauth", &sbuf);
        try userauth.authenticatePassword(&t, gpa, "alice", "pw", .{});
        var conn = try connection.Connection.init(&t, gpa);
        defer conn.deinit();

        const s = try conn.openSession(.{});
        defer s.deinit();
        try s.exec("upper");
        try s.writeData("abc");
        try s.sendEof();
        try s.drain();
        self.upper = try s.stdout.toOwnedSlice(gpa);
        self.status = s.exitStatus();

        const d = try conn.openDirectTcpip(.{ .host = "echo.invalid", .port = 7 });
        defer d.deinit();
        try d.writeData("ping");
        try d.sendEof();
        try d.drain();
        self.echo = try d.stdout.toOwnedSlice(gpa);

        self.bound = try conn.requestRemoteForward("127.0.0.1", 0);
        const fwd = try conn.acceptForwarded();
        defer fwd.session.deinit();
        try fwd.session.writeData("back");
        try fwd.session.sendEof();
        try fwd.session.drain();
        self.hello = try fwd.session.stdout.toOwnedSlice(gpa);

        const u = try conn.openDirectStreamlocal("/run/echo.sock", .{});
        defer u.deinit();
        try u.writeData("unix-ping");
        try u.sendEof();
        try u.drain();
        self.unix_echo = try u.stdout.toOwnedSlice(gpa);
        self.refused = if (conn.openDirectStreamlocal("/run/other.sock", .{})) |x| blk: {
            x.deinit();
            break :blk false;
        } else |e| e == error.ChannelOpenFailed;

        try conn.requestStreamlocalForward("/tmp/fwd.sock");
        const uf = try conn.acceptForwarded();
        defer uf.session.deinit();
        self.unix_path_len = uf.origin.socketPath().len;
        @memcpy(self.unix_path[0..self.unix_path_len], uf.origin.socketPath());
        try uf.session.writeData("unix-back");
        try uf.session.sendEof();
        try uf.session.drain();
        self.unix_hello = try uf.session.stdout.toOwnedSlice(gpa);
        try testing.expectError(error.ChannelRequestFailed, conn.cancelStreamlocalForward("/tmp/other.sock"));
        try testing.expectEqual(@as(u32, 1), conn.streamlocal_forwards);
        try conn.cancelStreamlocalForward("/tmp/fwd.sock");
        try testing.expectEqual(@as(u32, 0), conn.streamlocal_forwards);
        try t.sendDisconnect(@fromBackingInt(@intCast(11)), "done");
    }
};

test "serverconn loopback: our client's session, direct-tcpip, streamlocal and remote forwards against an application-driven server" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // The kernel picks the port (see `listenLoopback` in `server.zig` for why).
    const any_port = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = any_port.listen(io, .{}) catch return error.SkipZigTest;
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var client: LoopClient = .{ .port = port };
    const th = try std.Thread.spawn(.{}, LoopClient.run, .{&client});
    var app: LoopApp = .{};
    defer app.deinit();
    const server_err: ?anyerror = blk: {
        var fds = [_]std.posix.pollfd{.{ .fd = listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        if ((std.posix.poll(&fds, 30_000) catch 0) == 0) break :blk error.PeerNeverConnected;
        const stream = listener.accept(io) catch |e| break :blk e;
        defer stream.close(io);
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        const keys = [_]server_mod.HostKey{.{ .ed25519 = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x33)) catch unreachable }};
        var t = server_mod.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &keys }) catch |e| break :blk e;
        defer t.deinit();
        var conn = newServerConn(&t, gpa, .{ .password = .{ .checkFn = struct {
            fn f(_: *anyopaque, user: []const u8, pw: []const u8) bool {
                return std.mem.eql(u8, user, "alice") and std.mem.eql(u8, pw, "pw");
            }
        }.f } }, .{}) catch |e| break :blk e;
        defer conn.deinit();
        try testing.expectEqualStrings("alice", conn.user());
        app.serve(&conn) catch |e| break :blk e;
        break :blk null;
    };
    th.join();
    defer gpa.free(client.upper);
    defer gpa.free(client.echo);
    defer gpa.free(client.hello);
    defer gpa.free(client.unix_echo);
    defer gpa.free(client.unix_hello);
    if (client.err) |e| {
        std.debug.print("loopback client: {t} (server: {?t})\n", .{ e, server_err });
        return e;
    }
    if (server_err) |e| {
        std.debug.print("loopback server: {t}\n", .{e});
        return e;
    }
    try testing.expectEqualStrings("ABC", client.upper);
    try testing.expectEqual(@as(?u32, 0), client.status);
    try testing.expectEqualStrings("ping", client.echo);
    try testing.expectEqual(@as(u32, 4242), client.bound);
    try testing.expectEqualStrings("hello", client.hello);
    try testing.expectEqualStrings("unix-ping", client.unix_echo);
    try testing.expect(client.refused);
    try testing.expectEqualStrings("unix-hello", client.unix_hello);
    try testing.expectEqualStrings("/tmp/fwd.sock", client.unix_path[0..client.unix_path_len]);
    try testing.expectEqualStrings("backunix-back", app.back.items);
}

test "serverconn: answering a request sent without want_reply puts nothing on the wire" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "keepalive@openssh.com" }, .{ .b = 0 } }),
    }, .{});
    const req = (try h.conn.next()).global_request;
    try testing.expect(!req.want_reply);
    const before = (try h.sent()).len;
    try req.reply(true, "");
    try testing.expectEqual(before, (try h.sent()).len);
}

test "serverconn: only a global request still waiting for its reply holds back a refusal" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    const wants = try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "wants" }, .{ .b = 1 } });
    const silent = try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "silent" }, .{ .b = 0 } });
    try h.init(&.{ wants, silent, silent, wants, wants }, .{});
    try h.conn.pumpPacket();
    try h.conn.pumpPacket();
    // Answered but still the current one, a queued one that wants no reply.
    try (try h.conn.next()).global_request.reply(true, "");
    const before_refusal = (try h.sent()).len;
    h.conn.refuse_global_requests = true;
    try h.conn.pumpPacket(); // `silent`: dropped, nothing to send
    try h.conn.pumpPacket(); // `wants`: refused at once
    try testing.expectEqual(before_refusal + 1, (try h.sent()).len);
    // The current one wants no reply.
    _ = try h.conn.next();
    try h.conn.pumpPacket();
    try testing.expectEqual(before_refusal + 2, (try h.sent()).len);
}

test "serverconn: after DISCONNECT nothing more is read" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try msg(a, &.{ ty(.SSH_MSG_DISCONNECT), .{ .u = 11 }, .{ .s = "bye" }, .{ .s = "" } }),
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "late" }, .{ .b = 1 } }),
    }, .{});
    try h.conn.pumpPacket();
    try testing.expectError(error.ChannelClosed, h.conn.pumpPacket());
}

test "serverconn: refuse_global_requests answers while nobody calls next, and never before an earlier one" {
    var h = harness();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.init(&.{
        try openSession(a, 1, 1000, 1000),
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "keepalive@openssh.com" }, .{ .b = 1 } }),
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "no-reply-wanted" }, .{ .b = 0 } }),
        try msg(a, &.{ ty(.SSH_MSG_CHANNEL_DATA), .{ .u = 0 }, .{ .s = "abc" } }),
        // Not refused, and not answered yet when the last one comes.
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "tcpip-forward" }, .{ .b = 1 } }),
        try msg(a, &.{ ty(.SSH_MSG_GLOBAL_REQUEST), .{ .s = "keepalive@openssh.com" }, .{ .b = 1 } }),
    }, .{});
    const ch = try (try h.conn.next()).new_channel.accept();
    var buf: [3]u8 = undefined;
    h.conn.refuse_global_requests = true;
    try testing.expectEqual(@as(usize, 3), try ch.read(&buf));
    h.conn.refuse_global_requests = false;
    const out = try h.sent();
    try testing.expectEqual(@as(usize, 2), out.len);
    try expectMsg(a, out[1], &.{ty(.SSH_MSG_REQUEST_FAILURE)});
    try h.conn.pumpPacket();
    h.conn.refuse_global_requests = true;
    try h.conn.pumpPacket();
    try testing.expectEqual(@as(usize, 2), (try h.sent()).len);
    const kinds = [_][]const u8{ "tcpip-forward", "keepalive@openssh.com" };
    var i: usize = 0;
    while (i < kinds.len) switch (try h.conn.next()) {
        .global_request => |q| {
            try testing.expectEqualStrings(kinds[i], q.kind);
            i += 1;
        },
        else => {},
    };
}
