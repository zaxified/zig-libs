// SPDX-License-Identifier: MIT

//! Whole files over many requests at once, without I/O of their own: which
//! octets to ask for or to send next, and what an answer means.
//!
//! Both are used the same way: `pump` makes requests while there is room,
//! `accept` takes the answers to them, until `finished`. Several transfers may
//! share one `Session`; the context of an answer says whose it is.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const wire = @import("wire.zig");
const Session = @import("session.zig").Session;
const RequestId = @import("session.zig").RequestId;
const Refusal = @import("refusal.zig").Refusal;

pub const Options = struct {
    /// Where in the remote file to begin.
    offset: u64 = 0,
    /// How many octets at most; `null` is "to the end". A download without it
    /// is as long as the server says: it may never end.
    length: ?u64 = null,
    /// File data in one request; `null` is what the server takes. Cut to that
    /// in any case, 1 at least.
    chunk: ?u32 = null,
    /// Requests at one time, 1 to `max_requests`.
    requests: u16 = 64,
    /// File data asked for or sent and not answered yet. One request goes
    /// even when a chunk is larger than this.
    window: u32 = 2 * 1024 * 1024,
    /// Comes back with every answer of this transfer.
    context: u64 = 0,

    fn places(o: Options, chunk: u32) usize {
        return @max(1, @min(o.requests, max_requests, o.window / chunk));
    }
};

pub const max_requests = 1024;

pub const AcceptError = error{
    /// The answer is to no request of this transfer.
    NotOurs,
};

// ── from the server ─────────────────────────────────────────────────────────

/// Reads a remote file into a `Writer`, in order.
///
/// It begins with two requests and adds one with every answer, so a small
/// file does not cost a window of useless ones. An answer shorter than asked
/// for is completed by another request: it does not mean the end, only EOF
/// does. Answers that come out of order wait in memory, `window` at most.
pub const Download = struct {
    gpa: Allocator,
    handle: wire.Handle,
    chunk: u32,
    context: u64,
    ring: []Chunk,
    first: usize = 0,
    count: usize = 0,
    /// How many requests at one time by now.
    allowed: usize,
    next: u64,
    end: u64,
    /// Nothing is asked for at or beyond this offset for now: the room a
    /// `FileReader` has. Moving it is no end of the transfer.
    stop: u64 = std.math.maxInt(u64),
    /// The lowest offset at which the server said EOF.
    eof: ?u64 = null,
    delivered: u64 = 0,
    outcome: Outcome = .running,
    /// With `.refused`.
    refusal: Refusal = .{},

    pub const Outcome = enum {
        running,
        /// `length` octets are there.
        complete,
        /// The file ended.
        end_of_file,
        refused,
        /// The local writer failed.
        sink_failed,
    };

    const Chunk = struct {
        /// null: to be asked for (again).
        id: ?RequestId,
        /// The first octet still missing.
        offset: u64,
        missing: u32,
        /// Octets that came before their turn.
        held: std.ArrayList(u8) = .empty,
        state: enum { waiting, done, eof, refused } = .waiting,
    };

    pub fn init(gpa: Allocator, session: *const Session, handle: wire.Handle, options: Options) Allocator.Error!Download {
        const chunk = @max(1, @min(options.chunk orelse session.readChunk(), session.readChunk()));
        const ring = try gpa.alloc(Chunk, options.places(chunk));
        return .{
            .gpa = gpa,
            .handle = handle,
            .chunk = chunk,
            .context = options.context,
            .ring = ring,
            .allowed = @min(2, ring.len),
            .next = options.offset,
            .end = if (options.length) |n| options.offset +| n else std.math.maxInt(u64),
            .outcome = if (options.length == 0)
                .complete
            else if (options.offset == std.math.maxInt(u64))
                // No file has an octet there: its size would not fit.
                .end_of_file
            else
                .running,
        };
    }

    /// Requests still outstanding are not taken back: see `abandon`.
    pub fn deinit(d: *Download) void {
        for (0..d.count) |i| d.at(i).held.deinit(d.gpa);
        d.gpa.free(d.ring);
        d.* = undefined;
    }

    pub fn finished(d: *const Download) bool {
        return d.outcome != .running;
    }

    /// Begins anew at `offset`, keeping the ring. Requests still outstanding
    /// are not taken back: `abandon` first.
    pub fn restart(d: *Download, offset: u64) void {
        for (0..d.count) |i| d.at(i).held.deinit(d.gpa);
        d.first = 0;
        d.count = 0;
        d.allowed = @min(2, d.ring.len);
        d.next = offset;
        d.stop = std.math.maxInt(u64);
        d.eof = null;
        d.delivered = 0;
        d.outcome = if (offset == std.math.maxInt(u64)) .end_of_file else .running;
        d.refusal = .{};
    }

    /// Whether an answer to one of its requests is still to come.
    pub fn waiting(d: *const Download) bool {
        for (0..d.count) |i| if (d.at(i).id != null) return true;
        return false;
    }

    /// Lets go of all requests without an answer. The session tells of each
    /// with `.dropped`.
    pub fn abandon(d: *Download, session: *Session) void {
        for (0..d.count) |i| if (d.at(i).id) |id| session.abandon(id);
    }

    fn at(d: *const Download, i: usize) *Chunk {
        return &d.ring[(d.first + i) % d.ring.len];
    }

    /// Makes requests while the transfer and the session have room for them.
    pub fn pump(d: *Download, session: *Session, w: *Writer) Session.RequestError!void {
        if (d.finished()) return;
        for (0..d.count) |i| {
            const c = d.at(i);
            if (c.state != .waiting or c.id != null) continue;
            if (session.available() == 0) return;
            c.id = try d.ask(session, w, c.offset, c.missing);
        }
        const limit = @min(d.end, d.stop);
        while (d.count < d.allowed and d.eof == null and d.next < limit and session.available() != 0) {
            const len: u32 = @intCast(@min(d.chunk, limit - d.next));
            const id = try d.ask(session, w, d.next, len);
            d.count += 1;
            d.at(d.count - 1).* = .{ .id = id, .offset = d.next, .missing = len };
            d.next += len;
        }
    }

    fn ask(d: *Download, session: *Session, w: *Writer, offset: u64, len: u32) Session.RequestError!RequestId {
        return session.request(w, .{ .read = .{ .handle = d.handle.slice(), .offset = offset, .len = len } }, d.context);
    }

    /// Takes the answer to one of the READs. What is next in order goes to
    /// `sink` at once. How the transfer ends is told by `outcome`, not by an
    /// error: a refusal counts only when everything before it has arrived.
    /// After `error.OutOfMemory` the same answer may be given again, as long as
    /// what it borrows is there.
    pub fn accept(d: *Download, answer: Session.Answer, sink: *Writer) (AcceptError || Allocator.Error)!void {
        const i = for (0..d.count) |i| {
            if (d.at(i).id == answer.id) break i;
        } else return error.NotOurs;
        return d.take(i, answer, sink);
    }

    /// `accept` without a sink: what comes is kept until `settle`. For an
    /// answer that arrives while the sink is not to be called, and for a sink
    /// that uses the session itself: the octets it gets then lie in memory of
    /// this transfer and not in a buffer that the next answer overwrites.
    pub fn hold(d: *Download, answer: Session.Answer) (AcceptError || Allocator.Error)!void {
        const i = for (0..d.count) |i| {
            if (d.at(i).id == answer.id) break i;
        } else return error.NotOurs;
        return d.take(i, answer, null);
    }

    fn take(d: *Download, i: usize, answer: Session.Answer, sink: ?*Writer) (AcceptError || Allocator.Error)!void {
        const c = d.at(i);
        switch (answer.response) {
            .data => |data| {
                if (data.len > c.missing) return error.NotOurs;
                // Not past what `hold` has kept of the same chunk.
                if (i == 0 and sink != null and c.held.items.len == 0) {
                    if (!d.deliver(sink.?, data)) return;
                } else {
                    // All of it at once: no growing while more comes.
                    try c.held.ensureTotalCapacityPrecise(d.gpa, c.held.items.len + c.missing);
                    c.held.appendSliceAssumeCapacity(data);
                }
                c.offset += data.len;
                c.missing -= @intCast(data.len);
                if (c.missing == 0) {
                    c.state = .done;
                    // Only a whole answer speaks for a file with more in it.
                    d.allowed = @min(d.allowed + 1, d.ring.len);
                }
            },
            .status => |status| if (status.code == .eof) {
                c.state = .eof;
                d.eof = @min(d.eof orelse c.offset, c.offset);
            } else {
                c.state = .refused;
                // The first one in the file's order is the one that is told.
                for (0..i) |j| {
                    if (d.at(j).state == .refused) break;
                } else d.refusal = .from(status);
                // Nothing behind it is of use.
                d.eof = @min(d.eof orelse c.offset, c.offset);
            },
            else => return error.NotOurs,
        }
        c.id = null;
        if (sink) |w| d.settle(w);
    }

    fn deliver(d: *Download, sink: *Writer, data: []const u8) bool {
        sink.writeAll(data) catch {
            d.outcome = .sink_failed;
            return false;
        };
        d.delivered += data.len;
        return true;
    }

    /// Whether `settle` has something to do.
    pub fn ready(d: *const Download) bool {
        if (d.finished() or d.count == 0) return false;
        const c = d.at(0);
        return c.state != .waiting or c.held.items.len != 0;
    }

    /// Gives the sink what `hold` has kept and what is next in order. `hold`
    /// may be called meanwhile, from within the sink.
    pub fn settle(d: *Download, sink: *Writer) void {
        if (d.finished()) return;
        while (d.count != 0) {
            const c = d.at(0);
            // More of the same chunk may come while the sink has this.
            while (c.held.items.len != 0) {
                var held = c.held;
                c.held = .empty;
                defer held.deinit(d.gpa);
                if (!d.deliver(sink, held.items)) return;
            }
            switch (c.state) {
                .waiting => return,
                .eof => {
                    d.outcome = .end_of_file;
                    return;
                },
                .refused => {
                    d.outcome = .refused;
                    return;
                },
                .done => {
                    c.held.deinit(d.gpa);
                    d.first = (d.first + 1) % d.ring.len;
                    d.count -= 1;
                },
            }
        }
        if (d.next == d.end) d.outcome = .complete;
    }
};

// ── to the server ───────────────────────────────────────────────────────────

/// Writes a remote file from a `Reader`.
///
/// All requests go out without waiting for the answer to the one before, so
/// when one fails, later ones may have been carried out: the file is good up
/// to `confirmed` and may have a hole behind it.
pub const Upload = struct {
    gpa: Allocator,
    handle: wire.Handle,
    context: u64,
    ring: []Chunk,
    first: usize = 0,
    count: usize = 0,
    next: u64,
    end: u64,
    source_ended: bool = false,
    source_failed: bool = false,
    /// One chunk: a WRITE has its length in front of its data.
    staging: []u8,
    staged: usize = 0,
    /// Octets the server has said yes to, without a gap from the start.
    confirmed: u64 = 0,
    outcome: Outcome = .running,
    refusal: Refusal = .{},
    failing: bool = false,

    pub const Outcome = enum {
        running,
        complete,
        refused,
        /// The local reader failed. All that was sent has been answered.
        source_failed,
    };

    const Chunk = struct {
        id: ?RequestId,
        len: u32,
        state: enum { waiting, done, refused } = .waiting,
    };

    pub fn init(gpa: Allocator, session: *const Session, handle: wire.Handle, options: Options) Allocator.Error!Upload {
        const chunk = @max(1, @min(options.chunk orelse session.writeChunk(), session.writeChunk()));
        const ring = try gpa.alloc(Chunk, options.places(chunk));
        errdefer gpa.free(ring);
        return .{
            .gpa = gpa,
            .handle = handle,
            .context = options.context,
            .ring = ring,
            .staging = try gpa.alloc(u8, chunk),
            .next = options.offset,
            .end = if (options.length) |n| options.offset +| n else std.math.maxInt(u64),
        };
    }

    pub fn deinit(u: *Upload) void {
        u.gpa.free(u.ring);
        u.gpa.free(u.staging);
        u.* = undefined;
    }

    pub fn finished(u: *const Upload) bool {
        return u.outcome != .running;
    }

    /// Lets go of all requests without an answer. They are on their way: the
    /// server may still write what they carry.
    pub fn abandon(u: *Upload, session: *Session) void {
        for (0..u.count) |i| if (u.at(i).id) |id| session.abandon(id);
    }

    fn at(u: *const Upload, i: usize) *Chunk {
        return &u.ring[(u.first + i) % u.ring.len];
    }

    /// Reads from `source` and sends while the transfer and the session have
    /// room. Waits for a whole chunk of `source`, or for its end.
    pub fn pump(u: *Upload, session: *Session, w: *Writer, source: *Reader) Session.RequestError!void {
        while (u.sending() and session.available() != 0) {
            // A source that uses the session may have taken the last place.
            if (u.stage(source)) continue;
            if (u.staged == 0) break;
            try u.sendStaged(session, w);
        }
        u.settle();
    }

    /// Whether there is anything a free place in the session would be used for.
    pub fn sending(u: *const Upload) bool {
        return !u.finished() and !u.failing and !u.full();
    }

    /// Reads the next chunk from `source`, unless one is waiting or the source
    /// has ended: false. An answer may be accepted meanwhile, from within the
    /// source.
    pub fn stage(u: *Upload, source: *Reader) bool {
        if (u.staged != 0 or u.source_ended) return false;
        const want: usize = @intCast(@min(u.staging.len, u.end - u.next));
        const n = source.readSliceShort(u.staging[0..want]) catch blk: {
            u.source_failed = true;
            break :blk 0;
        };
        u.staged = n;
        if (n < u.staging.len) u.source_ended = true;
        return true;
    }

    /// `send` of what `stage` has read.
    pub fn sendStaged(u: *Upload, session: *Session, w: *Writer) Session.RequestError!void {
        try u.send(session, w, u.staging[0..u.staged]);
        u.staged = 0;
    }

    /// One WRITE of `data` at `next`: at most `staging.len` octets, and only
    /// with a free place in the ring (`full`) and in the session, and where
    /// `next + data.len` is an offset. `data` is not kept.
    pub fn send(u: *Upload, session: *Session, w: *Writer, data: []const u8) Session.RequestError!void {
        const id = try session.request(w, .{ .write = .{
            .handle = u.handle.slice(),
            .offset = u.next,
            .data = data,
        } }, u.context);
        u.count += 1;
        u.at(u.count - 1).* = .{ .id = id, .len = @intCast(data.len) };
        u.next += data.len;
    }

    pub fn full(u: *const Upload) bool {
        return u.count == u.ring.len;
    }

    /// Takes the answer to one of the WRITEs. See `Download.accept`.
    pub fn accept(u: *Upload, answer: Session.Answer) AcceptError!void {
        const i = for (0..u.count) |i| {
            if (u.at(i).id == answer.id) break i;
        } else return error.NotOurs;
        const c = u.at(i);
        const status = switch (answer.response) {
            .status => |status| status,
            else => return error.NotOurs,
        };
        c.id = null;
        if (status.code == .ok) {
            c.state = .done;
        } else {
            c.state = .refused;
            for (0..i) |j| {
                if (u.at(j).state == .refused) break;
            } else u.refusal = .from(status);
            u.failing = true;
        }
        u.settle();
    }

    /// Looks whether the transfer has come to its end.
    pub fn settle(u: *Upload) void {
        while (u.count != 0) {
            const c = u.at(0);
            switch (c.state) {
                .waiting => return,
                .refused => {
                    u.outcome = .refused;
                    return;
                },
                .done => {
                    u.confirmed += c.len;
                    u.first = (u.first + 1) % u.ring.len;
                    u.count -= 1;
                },
            }
        }
        if (u.source_ended and u.staged == 0 and !u.finished())
            u.outcome = if (u.source_failed) .source_failed else .complete;
    }
};
