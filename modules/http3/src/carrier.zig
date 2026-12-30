// SPDX-License-Identifier: MIT

//! `quic.Connection` as a transport of HTTP/3: what the engines of both sides run their sessions over. It
//! knows the connection and nothing of how its datagrams travel.

const quic = @import("quic");
const transport = @import("transport.zig");

const Connection = quic.Connection;
const StreamId = transport.StreamId;
const Dir = transport.Dir;

/// `quic.Connection` as `transport.zig` wants it.
pub const Carrier = struct {
    c: *Connection,

    pub const caps: transport.Caps = .{ .borrowed_write = true, .priorities = true, .per_stream_backpressure = true, .wide_error_codes = true, .datagrams = true, .send_progress = true };
    comptime {
        transport.assertTransport(Carrier);
    }

    pub fn event(t: *Carrier) ?transport.Event {
        return switch (t.c.event() orelse return null) {
            .stream_opened => |d| .{ .stream_opened = d },
            .streams_available => |d| .{ .streams_available = d },
            .readable => |id| .{ .readable = id },
            .writable => |id| .{ .writable = id },
            .stream_done => |id| .{ .stream_done = id },
            .stream_reset => |r| .{ .stream_reset = .{ .id = r.id, .code = r.code } },
            .stop_sending => |r| .{ .stop_sending = .{ .id = r.id, .code = r.code } },
            .early_data_rejected => .early_data_rejected,
            .closed => |x| .{ .closed = switch (x) {
                .local => |y| if (y.space == .application) .local else .{ .transport = y.code },
                .peer => |y| if (y.space == .application) .{ .application = y.code } else .{ .transport = y.code },
                .idle_timeout, .handshake_timeout, .path_lost, .stateless_reset, .version_mismatch => .lost,
                .peer_unreachable => .refused,
            } },
        };
    }

    pub fn acceptStream(t: *Carrier, dir: Dir) transport.AcceptError!?StreamId {
        return t.c.acceptStream(dir);
    }

    pub fn openStream(t: *Carrier, dir: Dir) transport.OpenError!StreamId {
        return t.c.openStream(dir);
    }

    pub fn peek(t: *Carrier, id: StreamId) transport.ReadError!transport.Readable {
        const r = try t.c.peek(id);
        return .{ .bytes = r.bytes, .fin = r.fin };
    }

    pub fn consume(t: *Carrier, id: StreamId, n: usize) void {
        t.c.consume(id, n);
    }

    pub fn write(t: *Carrier, id: StreamId, bytes: []const u8) transport.WriteError!usize {
        return t.c.write(id, bytes);
    }

    pub fn writeBorrowed(t: *Carrier, id: StreamId, bytes: []const u8, r: transport.Release) transport.WriteError!usize {
        return t.c.writeBorrowed(id, bytes, .{ .ctx = r.ctx, .func = r.func });
    }

    /// What the connection holds, without what runs over it.
    pub fn held(t: *const Carrier) u64 {
        return t.c.holds() - t.c.beside.octets;
    }

    pub fn finish(t: *Carrier, id: StreamId) transport.FinishError!void {
        return t.c.finish(id);
    }

    pub fn reset(t: *Carrier, id: StreamId, c: u62) void {
        t.c.reset(id, c);
    }

    pub fn stopSending(t: *Carrier, id: StreamId, c: u62) void {
        t.c.stopSending(id, c);
    }

    pub fn sendProgress(t: *const Carrier, id: StreamId) ?transport.SendProgress {
        const p = t.c.sendProgress(id) orelse return null;
        return .{ .given = p.given, .acked = p.acked, .acked_all = p.acked_all, .out_all = p.out_all, .waits = p.waits, .turns = p.turns };
    }

    pub fn setPriority(t: *Carrier, id: StreamId, p: transport.Priority) void {
        t.c.setPriority(id, .{ .urgency = p.urgency, .incremental = p.incremental });
    }

    pub fn close(t: *Carrier, c: u62, reason: []const u8) void {
        t.c.close(c, reason);
    }

    pub fn alpn(t: *const Carrier) []const u8 {
        return t.c.alpn();
    }

    pub fn info(t: *const Carrier) quic.connection.Info {
        return t.c.info();
    }

    pub fn peer(t: *const Carrier) ?transport.Address {
        return t.c.peer();
    }

    pub fn earlyData(t: *const Carrier) bool {
        return t.c.earlyData();
    }

    pub fn keepAlive(t: *Carrier, on: bool) void {
        t.c.keepAlive(on);
    }

    pub fn sendDatagram(t: *Carrier, bytes: []const u8) transport.DatagramError!void {
        return t.c.sendDatagram(bytes);
    }

    pub fn maxDatagramPayload(t: *const Carrier) ?usize {
        return t.c.maxDatagramPayload();
    }

    pub fn peekDatagram(t: *const Carrier) ?[]const u8 {
        return (t.c.peekDatagram() orelse return null).bytes;
    }

    pub fn consumeDatagram(t: *Carrier) void {
        t.c.consumeDatagram();
    }
};
