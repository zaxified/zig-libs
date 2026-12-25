// SPDX-License-Identifier: MIT

//! One SFTP connection for several tasks: each has a `Client` of its own, and
//! what they ask and are answered goes over one stream.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const wire = @import("wire.zig");
const session_zig = @import("session.zig");
const Session = session_zig.Session;
const RequestId = session_zig.RequestId;
const Framer = @import("framer.zig").Framer;
const Client = @import("client.zig").Client;

/// Lends clients to tasks.
///
/// **A client for each task.** `acquire` gives one, `release` takes it back; it
/// is a `Client` like any other, with everything built on it, and has its own
/// requests under way, refusal and buffers. Files and directories belong to the
/// connection: what one client has opened another may use.
///
/// **One reads.** A task of the connection takes in every answer as soon as it
/// comes and puts it before the client that asked. So a client that is slow,
/// or does not wait at all, holds up nobody, and an upload cannot get in the
/// way of a download. The answers lie in memory until they are fetched: at most
/// what a client has asked for, its transfers' `window` as a rule.
///
/// **Writing** is done by the tasks themselves, one at a time and whole
/// requests only.
///
/// **An end for one.** A canceled task gets `error.ReadFailed` when it waits
/// for an answer, and `error.WriteFailed` when it waits for its turn to write
/// (its client is done for then); the others notice nothing. Once a request
/// is being written cancelation waits: half of it would be the end for all.
/// So a stream that takes nothing any more holds up its writer until it fails.
///
/// **An end for all.** When the stream fails or the server talks nonsense
/// every client gets an error, `ReadFailed`, `ConnectionClosed` or
/// `WriteFailed`, now and from then on; `err` has the reason.
///
/// The connection must stay where it is from `init` to `deinit`, and its
/// allocator is used by all the tasks.
pub const Connection = struct {
    gpa: Allocator,
    io: Io,
    reader: *Reader,
    writer: *Writer,
    options: Client.Options,
    /// Has greeted the server. The others are made after it.
    first: Session,
    task: Io.Future(void),

    /// Who holds it writes. Before `mutex`, never after it.
    out: Io.Mutex = .init,

    /// Over everything below and the inboxes of the ports.
    mutex: Io.Mutex = .init,
    ports: std.DoublyLinkedList = .{},
    places: std.ArrayList(Place) = .empty,
    free: ?u16 = null,
    /// Files that were opened for a client that is gone. The next one that
    /// writes closes them.
    ///
    /// Has room for one for each of `places`, and more there cannot be: as many
    /// places are free as the clients there are may still take (`acquire`) and
    /// one for each of these. A client that goes gives up at least one for each
    /// handle it leaves here, since its session still counts the request.
    orphans: std.ArrayList(wire.Handle) = .empty,
    /// Why the connection is over.
    err: ?Client.TransportError = null,

    /// A request on the way. Its id on the wire is the place, with a count in
    /// the upper half: an answer that comes twice finds nobody.
    const Place = struct {
        id: RequestId,
        state: enum { free, used } = .free,
        /// null: the client is gone.
        port: ?*Port = null,
        /// The id its client has given it.
        local: RequestId = 0,
        opens: bool = false,
        next_free: ?u16 = null,
    };

    const max_places = 1 << 16;

    pub const InitError = Client.InitError || Io.ConcurrentError;

    /// Greets the server and starts the task that reads. `reader` and `writer`
    /// are the caller's, must not share state (they are used at the same
    /// time), and have to outlive the connection. **No time limit on idle
    /// reads:** the reader waits also when nobody has asked for anything.
    /// `max_outstanding` is for each client.
    pub fn init(c: *Connection, gpa: Allocator, io: Io, reader: *Reader, writer: *Writer, options: Client.Options) InitError!void {
        var client: Client = try .init(gpa, reader, writer, options);
        errdefer client.deinit();
        c.* = .{
            .gpa = gpa,
            .io = io,
            .reader = reader,
            .writer = writer,
            .options = options,
            .first = client.session,
            .task = undefined,
        };
        // The task has it to itself, with what it may have of the next packet.
        c.first.framer = .{ .max_packet = client.session.framer.max_packet };
        c.task = try io.concurrent(receive, .{ c, client.session.framer });
    }

    /// Every client has to be released before. The stream stays open.
    pub fn deinit(c: *Connection) void {
        std.debug.assert(c.ports.first == null);
        c.task.cancel(c.io);
        c.places.deinit(c.gpa);
        c.orphans.deinit(c.gpa);
        c.first.deinit();
        c.* = undefined;
    }

    pub const AcquireError = Allocator.Error || error{
        /// 65536 requests under way are the most, all clients together.
        TooManyClients,
    };

    /// A client for one task, until `release`.
    pub fn acquire(c: *Connection) AcquireError!*Client {
        const p = try c.gpa.create(Port);
        errdefer c.gpa.destroy(p);
        p.* = .{
            .connection = c,
            .client = .{
                .gpa = c.gpa,
                .reader = &p.reader,
                .writer = &p.writer,
                .session = try .likewise(c.gpa, &c.first, c.options.max_outstanding),
            },
            .reader = .{ .vtable = &.{ .stream = Port.stream, .readVec = Port.readVec }, .buffer = &p.none, .seek = 0, .end = 0 },
            .writer = .{ .vtable = &.{ .drain = Port.drain, .flush = Port.flush }, .buffer = &p.small },
        };
        errdefer p.client.session.deinit();
        try p.staged.ensureTotalCapacity(c.gpa, p.small.len);
        errdefer p.staged.deinit(c.gpa);
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        try c.addPlaces(c.options.max_outstanding);
        c.ports.append(&p.node);
        return &p.client;
    }

    /// Nothing of the client may be used any more, streams and listings
    /// included. Answers that came and were not taken, or are still to come, are
    /// dropped, and what they open is closed, by the next client that writes.
    /// What it has open stays open: `close` first.
    pub fn release(c: *Connection, client: *Client) void {
        const p: *Port = @fieldParentPtr("client", client);
        {
            c.mutex.lockUncancelable(c.io);
            defer c.mutex.unlock(c.io);
            c.ports.remove(&p.node);
            c.takeHandles(p.reader.buffered(), .handle);
            c.takeHandles(p.inbox.items, .handle);
            // And a CLOSE of its own for such a file may not be written yet.
            p.staged.appendSliceAssumeCapacity(p.writer.buffered());
            c.takeHandles(p.staged.items, .close);
            for (c.places.items) |*place| if (place.port == p) {
                place.port = null;
            };
        }
        // Not before: another one's `acquire` looks at the session of all.
        client.deinit();
        p.inbox.deinit(c.gpa);
        p.fetched.deinit(c.gpa);
        p.staged.deinit(c.gpa);
        c.gpa.destroy(p);
    }

    /// Of whole `packets` the handles in those of this `kind`, HANDLE or CLOSE:
    /// in both nothing but the handle follows the id. With `mutex`.
    fn takeHandles(c: *Connection, packets: []const u8, kind: wire.PacketType) void {
        var rest = packets;
        while (rest.len >= 4) {
            const len = std.mem.readInt(u32, rest[0..4], .big);
            if (rest.len - 4 < len) return;
            const body = rest[4..][0..len];
            rest = rest[4 + len ..];
            if (body.len < 9 or body[0] != @backingInt(kind)) continue;
            const n = std.mem.readInt(u32, body[5..9], .big);
            if (n != body.len - 9) continue;
            c.orphans.appendAssumeCapacity(wire.Handle.from(body[9..]) catch continue);
        }
    }

    /// Room for the requests of one more client, beside those that the ones
    /// gone have left. With `mutex`.
    fn addPlaces(c: *Connection, n: u16) AcquireError!void {
        var free: usize = 0;
        for (c.places.items) |place| free += @intFromBool(place.state == .free);
        var wanted: usize = n;
        var node = c.ports.first;
        while (node) |x| : (node = x.next) {
            const p: *Port = @alignCast(@fieldParentPtr("node", x));
            wanted += p.client.session.slots.len;
        }
        for (c.places.items) |place| wanted -= @intFromBool(place.state == .used and place.port != null);
        // Each of them will be a request too.
        wanted += c.orphans.items.len;
        if (free >= wanted) return;
        const more = wanted - free;
        const had = c.places.items.len;
        // One of `orphans` for each, so that none is lost for want of memory.
        if (had + more > max_places) return error.TooManyClients;
        try c.orphans.ensureTotalCapacity(c.gpa, had + more);
        for (try c.places.addManyAsSlice(c.gpa, more), had..) |*place, i| {
            place.* = .{ .id = @intCast(i), .next_free = c.free };
            c.free = @intCast(i);
        }
    }

    fn find(c: *Connection, id: RequestId) ?*Place {
        const i = id % max_places;
        if (i >= c.places.items.len) return null;
        const place = &c.places.items[i];
        return if (place.state == .used and place.id == id) place else null;
    }

    fn fail(c: *Connection, err: Client.TransportError) void {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        if (c.err == null) c.err = err;
        var node = c.ports.first;
        while (node) |x| : (node = x.next) {
            const p: *Port = @alignCast(@fieldParentPtr("node", x));
            p.arrived.signal(c.io);
        }
    }

    // ── from the server ─────────────────────────────────────────────────────

    fn receive(c: *Connection, had: Framer) void {
        var framer = had;
        defer framer.deinit(c.gpa);
        c.receiveAll(&framer) catch |err| c.fail(err);
    }

    fn receiveAll(c: *Connection, framer: *Framer) Client.TransportError!void {
        const r = c.reader;
        while (true) {
            var bytes: []const u8 = r.buffered();
            const had = bytes.len;
            const got = framer.next(c.gpa, &bytes);
            r.toss(had - bytes.len);
            if (try got) |body| {
                try c.deliver(body);
                continue;
            }
            r.seek = 0;
            r.end = 0;
            r.fillMore() catch |err| switch (err) {
                error.EndOfStream => return error.ConnectionClosed,
                error.ReadFailed => return error.ReadFailed,
            };
        }
    }

    fn deliver(c: *Connection, body: []const u8) Client.TransportError!void {
        // The type and the id; its client looks at the rest.
        if (body.len < 5) return error.MalformedPacket;
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        const place = c.find(std.mem.readInt(u32, body[1..5], .big)) orelse return error.UnknownRequest;
        if (place.port) |p| {
            const packet = p.inbox.addManyAsSlice(c.gpa, 4 + body.len) catch return error.OutOfMemory;
            std.mem.writeInt(u32, packet[0..4], @intCast(body.len), .big);
            @memcpy(packet[4..], body);
            std.mem.writeInt(u32, packet[5..9], place.local, .big);
            p.arrived.signal(c.io);
        } else if (place.opens) {
            const answer = try wire.parseResponse(body);
            if (answer.response == .handle)
                c.orphans.appendAssumeCapacity(wire.Handle.from(answer.response.handle) catch return error.MalformedPacket);
        }
        place.id +%= max_places;
        place.state = .free;
        place.port = null;
        place.next_free = c.free;
        c.free = @intCast(place.id % max_places);
    }

    // ── to the server ───────────────────────────────────────────────────────

    /// A place there has to be. With `mutex`.
    fn take(c: *Connection, port: ?*Port, local: RequestId) *Place {
        const place = &c.places.items[c.free.?];
        c.free = place.next_free;
        place.state = .used;
        place.port = port;
        place.local = local;
        place.opens = false;
        return place;
    }

    /// Takes a place for each of the requests in `packets` and gives them the
    /// ids of the places. With `out`.
    fn register(c: *Connection, p: *Port, packets: []u8) Writer.Error!void {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        if (c.err != null) return error.WriteFailed;
        var rest = packets;
        while (rest.len != 0) {
            const len = 4 + std.mem.readInt(u32, rest[0..4], .big);
            const kind: wire.PacketType = @fromBackingInt(@intCast(rest[4]));
            const place = c.take(p, std.mem.readInt(u32, rest[5..9], .big));
            place.opens = kind == .open or kind == .opendir;
            std.mem.writeInt(u32, rest[5..9], place.id, .big);
            rest = rest[len..];
        }
    }

    /// With `out`.
    fn write(c: *Connection, packets: []const u8, and_flush: bool) Writer.Error!void {
        while (true) {
            const handle = handle: {
                c.mutex.lockUncancelable(c.io);
                defer c.mutex.unlock(c.io);
                if (c.orphans.items.len == 0 or c.free == null) break;
                const handle = c.orphans.pop().?;
                const place = c.take(null, 0);
                break :handle .{ place.id, handle };
            };
            wire.writeRequest(c.writer, std.math.maxInt(u32), handle[0], .{ .close = handle[1].slice() }) catch return error.WriteFailed;
        }
        try c.writer.writeAll(packets);
        if (and_flush) try c.writer.flush();
    }
};

/// One client and its end of the connection: a reader over what was put into
/// `inbox`, and a writer that cuts what comes into requests.
const Port = struct {
    connection: *Connection,
    client: Client,
    node: std.DoublyLinkedList.Node = .{},

    reader: Reader,
    /// The first buffer of `reader`: `fillMore` wants room for one octet.
    none: [1]u8 = undefined,
    /// Whole packets, with the ids its client knows. With the connection's
    /// `mutex`.
    inbox: std.ArrayList(u8) = .empty,
    arrived: Io.Condition = .init,
    /// What `reader` has for its buffer. The two change places when it has
    /// been used up, so that nothing is copied.
    fetched: std.ArrayList(u8) = .empty,

    writer: Writer,
    /// Gathers the small pieces a request is written in.
    small: [512]u8 = undefined,
    /// Requests not written yet, the last one perhaps not whole. There is
    /// always room for `small` behind them.
    staged: std.ArrayList(u8) = .empty,
    /// Some lie in the buffer of the connection's writer.
    unflushed: bool = false,

    /// So much is gathered before others have to wait while it is written.
    const enough = 64 * 1024;

    // `Client` reads by `fillMore`, and only when it has used up all there is.
    fn readVec(r: *Reader, _: [][]u8) Reader.Error!usize {
        const p: *Port = @alignCast(@fieldParentPtr("reader", r));
        const c = p.connection;
        std.debug.assert(r.seek == r.end);
        c.mutex.lock(c.io) catch return error.ReadFailed;
        defer c.mutex.unlock(c.io);
        while (p.inbox.items.len == 0) {
            if (c.err) |err| return if (err == error.ConnectionClosed) error.EndOfStream else error.ReadFailed;
            p.arrived.wait(c.io, &c.mutex) catch return error.ReadFailed;
        }
        std.mem.swap(std.ArrayList(u8), &p.inbox, &p.fetched);
        p.inbox.clearRetainingCapacity();
        r.buffer = p.fetched.allocatedSlice();
        r.seek = 0;
        r.end = p.fetched.items.len;
        return 0;
    }

    fn stream(_: *Reader, _: *Writer, _: Io.Limit) Reader.StreamError!usize {
        unreachable; // nobody but the client reads, and not like this
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const p: *Port = @alignCast(@fieldParentPtr("writer", w));
        const gpa = p.connection.gpa;
        p.staged.ensureUnusedCapacity(gpa, w.end + p.small.len) catch return error.WriteFailed;
        p.staged.appendSliceAssumeCapacity(w.buffered());
        w.end = 0;
        var n: usize = 0;
        for (data, 0..) |part, i| for (0..if (i == data.len - 1) splat else 1) |_| {
            p.staged.ensureUnusedCapacity(gpa, part.len + p.small.len) catch return error.WriteFailed;
            p.staged.appendSliceAssumeCapacity(part);
            n += part.len;
        };
        if (p.staged.items.len >= enough) try p.send(false);
        return n;
    }

    fn flush(w: *Writer) Writer.Error!void {
        const p: *Port = @alignCast(@fieldParentPtr("writer", w));
        if (w.end != 0) _ = try drain(w, &.{""}, 1);
        try p.send(true);
    }

    /// Writes the whole requests in `staged`.
    fn send(p: *Port, and_flush: bool) Writer.Error!void {
        const c = p.connection;
        var len: usize = 0;
        while (p.staged.items.len - len >= 4) {
            const next = 4 + std.mem.readInt(u32, p.staged.items[len..][0..4], .big);
            if (p.staged.items.len - len < next) break;
            len += next;
        }
        if (len == 0 and !(and_flush and p.unflushed)) return;
        const packets = p.staged.items[0..len];
        // Here the task may still be canceled, and nobody else is harmed.
        c.out.lock(c.io) catch return error.WriteFailed;
        defer c.out.unlock(c.io);
        const before = c.io.swapCancelProtection(.blocked);
        defer _ = c.io.swapCancelProtection(before);
        try c.register(p, packets);
        c.write(packets, and_flush) catch {
            c.fail(error.WriteFailed);
            return error.WriteFailed;
        };
        p.unflushed = !and_flush;
        p.staged.replaceRangeAssumeCapacity(0, len, &.{});
    }
};
