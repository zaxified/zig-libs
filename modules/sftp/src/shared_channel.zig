// SPDX-License-Identifier: MIT

//! A `std.Io.Reader` and a `std.Io.Writer` over an SSH channel that different
//! tasks may use at the same time.

const std = @import("std");
const Io = std.Io;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// `ChannelStream` for `Connection` and `Server.serveParallel`: one task may
/// read while another writes. `Channel` is `ssh.connection.Session`, or
/// `ssh.serverconn.Channel` for a server, or anything with the same
/// declarations as this file uses.
///
/// An SSH connection has one owner: its keys and counters, its windows and the
/// packets of a re-exchange are for one at a time. Here that owner is whoever
/// has `gate`. What makes this work is what nobody does while he has it:
///
/// - **Waiting for the peer to send something.** Who has nothing to do until a
///   packet comes lets go of the gate first, and one of those who wait reads
///   from the network. So one that waits for an answer is in nobody's way.
/// - **Writing to the network.** Packets are made under the gate and put into
///   memory, and a task of the stream sends them. So whoever reads can always
///   go on reading, and has room for its own packets (new window for the
///   peer, its half of a re-exchange): two sides that both write cannot end up
///   waiting for each other.
///
/// **What still makes others wait:** a peer that stops in the middle of a
/// packet, and a key re-exchange, which has to be gone through in one piece.
/// The bound for both is a time limit on the transport's reader; then the
/// connection is over for all.
///
/// **Somebody has to read** all the time, as `Connection` and `serveParallel`
/// do: the peer may begin a re-exchange whenever it likes, and waits for the
/// answer before it sends more.
///
/// **A window used up** makes its writer wait like a reader does, without the
/// gate, so the message that opens it is taken in by either of them.
///
/// **Errors** of the network belong to all: whoever uses the stream then gets
/// one, and a write may have looked good that never went out. Canceling a task
/// that waits for the peer here can be the end for the others too, since it may
/// be the one that reads for them. `Connection` and `serveParallel` cancel only
/// when all is over. **A cancelation waits for the rest of a packet** that has
/// begun, and of a re-exchange: with half of it taken in the transport would be
/// lost.
///
/// **Memory:** about `max_unsent` octets that wait to be sent, twice, and what
/// `ssh` holds: data up to the channel's window (a client's `max_output`), and
/// during a re-exchange up to its `max_pending_bytes`.
pub fn SharedChannelStream(comptime Channel: type) type {
    return struct {
        io: Io,
        channel: *Channel,
        reader: Reader,
        writer: Writer,
        /// Over the channel, its connection and its transport. For whoever
        /// wants to do something else with them meanwhile: another channel, a
        /// `sendRequest`. Such a call must not wait for the peer.
        gate: Io.Mutex = .init,
        /// Of a client's `stdout`: how much has been read already.
        taken: usize = 0,
        /// Why `reader` or `writer` failed first.
        err: ?anyerror = null,

        // The network, as the transport sees it.
        lower: *Reader,
        upper: *Writer,
        from_peer: Reader,
        to_peer: Writer,
        small: [32]u8 = undefined,

        /// Over everything below, and over `lower` but for the one who fills.
        mutex: Io.Mutex = .init,
        /// `turn` has changed, or `unsent` or an end.
        changed: Io.Condition = .init,
        /// Counts what may have changed for one who waits: octets that came, a
        /// packet that was seen to. Who finds nothing to do under the gate
        /// remembers it, and does not begin to wait when it has moved on since.
        turn: u64 = 0,
        /// Somebody reads from the network. `lower` is his.
        filling: bool = false,
        end: ?Reader.Error = null,
        unsent: std.ArrayList(u8) = .empty,
        sending: std.ArrayList(u8) = .empty,
        /// The sender has some that are not sent yet.
        busy: bool = false,
        /// Writing to the network failed.
        cut: bool = false,
        /// `ssh` has failed in the middle of something: what comes after it
        /// cannot be believed.
        broken: bool = false,
        over: bool = false,
        /// What `ServerConn.refuse_global_requests` was.
        refused_before: bool = false,
        gpa: std.mem.Allocator,
        sender: Io.Future(void) = undefined,

        const Self = @This();
        /// Only a client's `Session` has the transport itself.
        const serves = !@hasField(Channel, "t");

        /// Who sends data waits while so many octets have not been sent.
        const enough_unsent = 256 * 1024;
        /// And who reads packets, which may make others, while it is so many.
        pub const max_unsent = 1024 * 1024;
        /// Of data, under the gate at one time.
        const piece = 32 * 1024;

        /// Takes the transport's reader and writer over until `finish`, and
        /// starts the task that sends. The value stays where it is meanwhile;
        /// `gpa` is used by several tasks. The buffers are as in `ChannelStream`.
        pub fn init(self: *Self, gpa: std.mem.Allocator, io: Io, channel: *Channel, read_buffer: []u8, write_buffer: []u8) Io.ConcurrentError!void {
            const t = transportOf(channel);
            self.* = .{
                .io = io,
                .gpa = gpa,
                .channel = channel,
                .reader = .{ .vtable = &.{ .stream = stream }, .buffer = read_buffer, .seek = 0, .end = 0 },
                .writer = .{ .vtable = &.{ .drain = drain }, .buffer = write_buffer },
                .lower = t.reader,
                .upper = t.writer,
                .from_peer = .{ .vtable = &.{ .stream = streamPeer }, .buffer = undefined, .seek = 0, .end = 0 },
                .to_peer = .{ .vtable = &.{ .drain = drainPeer, .flush = flushPeer }, .buffer = &.{} },
            };
            self.from_peer.buffer = &self.small;
            self.sender = try io.concurrent(send, .{self});
            t.reader = &self.from_peer;
            t.writer = &self.to_peer;
            if (serves) self.refused_before = self.refuse(true);
        }

        /// Waits until all is sent, or cannot be, and gives the transport
        /// back, with what it had read ahead. Nobody may use `reader` or
        /// `writer` any more. After an error, whichever, the transport is good
        /// for nothing. A cancelation waits here for nothing any more, but
        /// counts as such an error.
        pub fn finish(self: *Self) FinishError!void {
            const io = self.io;
            self.mutex.lockUncancelable(io);
            while (!self.cut and (self.busy or self.unsent.items.len != 0))
                self.changed.wait(io, &self.mutex) catch break;
            const all = !self.cut and !self.busy and self.unsent.items.len == 0;
            self.over = true;
            self.changed.broadcast(io);
            self.mutex.unlock(io);
            if (all) self.sender.await(io) else self.sender.cancel(io);
            const t = transportOf(self.channel);
            // Read ahead, and still there in the buffer they came from.
            self.lower.seek -= @min(self.lower.seek, self.from_peer.bufferedLen());
            t.reader = self.lower;
            t.writer = self.upper;
            self.unsent.deinit(self.gpa);
            self.sending.deinit(self.gpa);
            if (serves) _ = self.refuse(self.refused_before);
            if (!all) return error.WriteFailed;
            if (self.broken) return error.BrokenTransport;
        }

        pub const FinishError = error{
            /// A part of a packet may be out.
            WriteFailed,
            /// A packet or a re-exchange was not gone through to its end:
            /// what comes next cannot be read, or not be sent. `err` may say why.
            BrokenTransport,
        };

        /// Nobody calls `next` meanwhile, which would answer a keepalive.
        fn refuse(self: *Self, on: bool) bool {
            if (!@hasField(@TypeOf(self.channel.conn.*), "refuse_global_requests")) return false;
            defer self.channel.conn.refuse_global_requests = on;
            return self.channel.conn.refuse_global_requests;
        }

        fn transportOf(channel: *Channel) @TypeOf(if (serves) channel.conn.t else channel.t) {
            return if (serves) channel.conn.t else channel.t;
        }

        // ── the network ─────────────────────────────────────────────────────

        /// The task that sends.
        fn send(self: *Self) void {
            const io = self.io;
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            while (true) {
                while (self.cut or self.unsent.items.len == 0) {
                    if (self.over) return;
                    self.changed.wait(io, &self.mutex) catch return;
                }
                std.mem.swap(std.ArrayList(u8), &self.unsent, &self.sending);
                self.busy = true;
                self.changed.broadcast(io);
                self.mutex.unlock(io);
                const sent = if (self.upper.writeAll(self.sending.items)) self.upper.flush() else |err| err;
                self.mutex.lockUncancelable(io);
                self.sending.clearRetainingCapacity();
                self.busy = false;
                if (sent) |_| {} else |_| self.cut = true;
                self.changed.broadcast(io);
                if (self.cut) return;
            }
        }

        fn drainPeer(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
            const self: *Self = @alignCast(@fieldParentPtr("to_peer", w));
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            if (self.cut) return error.WriteFailed;
            var n: usize = 0;
            for (data, 0..) |part, i| for (0..if (i == data.len - 1) splat else 1) |_| {
                self.unsent.appendSlice(self.gpa, part) catch {
                    // Nothing can come behind a part of a packet.
                    self.cut = true;
                    self.changed.broadcast(self.io);
                    return error.WriteFailed;
                };
                n += part.len;
            };
            return n;
        }

        fn flushPeer(w: *Writer) Writer.Error!void {
            const self: *Self = @alignCast(@fieldParentPtr("to_peer", w));
            self.changed.broadcast(self.io);
        }

        /// Octets for the transport, with the gate: the rest of a packet, or a
        /// re-exchange.
        fn streamPeer(r: *Reader, w: *Writer, limit: Io.Limit) Reader.StreamError!usize {
            const self: *Self = @alignCast(@fieldParentPtr("from_peer", r));
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            while (true) {
                // First of all: who fills does it without `mutex`.
                if (self.filling) {
                    self.changed.wait(self.io, &self.mutex) catch return error.ReadFailed;
                    continue;
                }
                if (self.lower.bufferedLen() != 0) break;
                if (self.end) |err| return err;
                self.fill();
            }
            const n = try w.write(limit.sliceConst(self.lower.buffered()));
            self.lower.toss(n);
            return n;
        }

        /// With `mutex`, which it lets go of. Nobody else fills, and `lower` is
        /// empty. Until `filling` is false again nobody looks at `lower`.
        fn fill(self: *Self) void {
            if (self.end != null) return;
            self.filling = true;
            self.mutex.unlock(self.io);
            self.lower.seek = 0;
            self.lower.end = 0;
            const got = self.lower.fillMore();
            self.mutex.lockUncancelable(self.io);
            self.filling = false;
            if (got) |_| {} else |err| self.end = err;
            self.turned();
        }

        /// With `mutex`.
        fn turned(self: *Self) void {
            self.turn += 1;
            self.changed.broadcast(self.io);
        }

        // ── the channel ─────────────────────────────────────────────────────

        /// With the gate, when there is nothing to do but for the peer: takes
        /// in one packet, or lets go of the gate until one may be there. What
        /// was true before has to be looked at again.
        fn step(self: *Self) anyerror!void {
            const io = self.io;
            // Here is between two packets. Further down a cancelation is seen
            // only when nothing at all of the next one is there, and a peer
            // may never let that be.
            try io.checkCancel();
            const t = transportOf(self.channel);
            {
                self.mutex.lockUncancelable(io);
                defer self.mutex.unlock(io);
                if (self.broken) return error.ChannelClosed;
                const there = t.hasPending() or self.from_peer.bufferedLen() != 0 or
                    (!self.filling and self.lower.bufferedLen() != 0);
                // The end came between two packets, and nothing is broken.
                if (!there and !self.filling) if (self.end) |err| return err;
                const seen = self.turn;
                if (!there or self.unsent.items.len > max_unsent) {
                    self.gate.unlock(io);
                    defer {
                        // Never waiting for the gate with `mutex`.
                        self.mutex.unlock(io);
                        self.gate.lockUncancelable(io);
                        self.mutex.lockUncancelable(io);
                    }
                    if (there) {
                        while (!self.cut and self.unsent.items.len > max_unsent) try self.changed.wait(io, &self.mutex);
                    } else while (self.turn == seen) {
                        if (self.filling) try self.changed.wait(io, &self.mutex) else self.fill();
                    }
                    return;
                }
            }
            const before = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(before);
            const taken_in = if (serves) self.channel.conn.pumpPacket() else self.channel.pumpPacket();
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            self.turned();
            _ = taken_in catch |err| {
                self.broken = true;
                return err;
            };
        }

        /// `ssh` has said no to sending something. A closed channel is no harm
        /// to the transport.
        fn noteIfBroken(self: *Self, result: anytype) @TypeOf(result) {
            return result catch |err| {
                if (err != error.ChannelClosed) {
                    self.mutex.lockUncancelable(self.io);
                    defer self.mutex.unlock(self.io);
                    self.broken = true;
                    self.turned();
                }
                return err;
            };
        }

        fn failed(self: *Self, err: anyerror) void {
            if (self.err == null) self.err = err;
        }

        fn stream(r: *Reader, w: *Writer, limit: Io.Limit) Reader.StreamError!usize {
            const self: *Self = @alignCast(@fieldParentPtr("reader", r));
            const channel = self.channel;
            self.gate.lock(self.io) catch return error.ReadFailed;
            defer self.gate.unlock(self.io);
            while (true) {
                if (serves) {
                    if (channel.buffered().len != 0) {
                        const buffer = limit.slice(try w.writableSliceGreedy(1));
                        // It may send new window, and begin a re-exchange.
                        const before = self.io.swapCancelProtection(.blocked);
                        defer _ = self.io.swapCancelProtection(before);
                        const n = self.noteIfBroken(channel.read(buffer)) catch |err| {
                            self.failed(err);
                            return error.ReadFailed;
                        };
                        w.advance(n);
                        return n;
                    }
                    if (channel.gotEof()) return error.EndOfStream;
                } else {
                    const out = &channel.stdout;
                    if (self.taken != out.items.len) {
                        const n = try w.write(limit.sliceConst(out.items[self.taken..]));
                        self.taken += n;
                        // Others may put more behind it all the time, and what
                        // has been read counts against `max_output`.
                        if (self.taken == out.items.len or (self.taken >= 256 * 1024 and self.taken >= out.items.len / 2)) {
                            out.replaceRangeAssumeCapacity(0, self.taken, &.{});
                            self.taken = 0;
                        }
                        return n;
                    }
                    if (channel.ch.got_eof or channel.ch.got_close) return error.EndOfStream;
                }
                self.step() catch |err| {
                    self.failed(err);
                    return error.ReadFailed;
                };
            }
        }

        fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
            const self: *Self = @alignCast(@fieldParentPtr("writer", w));
            try self.sendData(w.buffered());
            w.end = 0;
            var n: usize = 0;
            for (data, 0..) |part, i| for (0..if (i == data.len - 1) splat else 1) |_| {
                try self.sendData(part);
                n += part.len;
            };
            return n;
        }

        fn sendData(self: *Self, data: []const u8) Writer.Error!void {
            const io = self.io;
            const state = if (serves) &self.channel.state else &self.channel.ch;
            var rest = data;
            while (rest.len != 0) {
                {
                    self.mutex.lockUncancelable(io);
                    defer self.mutex.unlock(io);
                    while (!self.cut and self.unsent.items.len > enough_unsent)
                        self.changed.wait(io, &self.mutex) catch return error.WriteFailed;
                }
                self.gate.lock(io) catch return error.WriteFailed;
                defer self.gate.unlock(io);
                self.sendPiece(state, &rest) catch |err| {
                    self.failed(err);
                    return error.WriteFailed;
                };
            }
        }

        fn sendPiece(self: *Self, state: anytype, rest: *[]const u8) anyerror!void {
            if (state.remote_window == 0 and !state.got_close) return self.step();
            // No more than the window: these would wait for the peer with the
            // gate. A closed channel says so itself.
            const n = if (state.remote_window == 0) rest.len else @min(rest.len, state.remote_window, piece);
            const part = rest.*[0..n];
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            try self.noteIfBroken(if (serves) self.channel.write(part) else self.channel.writeData(part));
            rest.* = rest.*[n..];
        }
    };
}
