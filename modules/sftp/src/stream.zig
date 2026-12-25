// SPDX-License-Identifier: MIT

//! A `std.Io.Reader` and a `std.Io.Writer` over an open remote file, on a
//! `Client`: `Download` reads ahead into the caller's buffer, `Upload` writes
//! behind out of it.
//!
//! Both share the client's one owner and session. Calls of the client, and
//! other streams of it, may come at any time between two calls of a stream: an
//! answer that arrives meanwhile is taken by the stream it belongs to
//! (`Client.step`). A stream stays at its address from `init` to `deinit`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const wire = @import("wire.zig");
const transfer = @import("transfer.zig");
const Session = @import("session.zig").Session;
const Refusal = @import("refusal.zig").Refusal;
const client_zig = @import("client.zig");
const Client = client_zig.Client;
const File = client_zig.File;

/// Why a stream failed: what `ReadFailed` and `WriteFailed` stand for.
pub const Error = Client.Error || error{
    /// The file or the client has been closed.
    Closed,
};

pub const Options = struct {
    /// Where in the remote file to begin.
    offset: u64 = 0,
    /// File data in one request; `null` is what the server takes, and for a
    /// reader no more than an eighth of its buffer (4 KiB at least).
    chunk: ?u32 = null,
    /// Requests at one time. `Client.Options.max_outstanding` holds as well.
    requests: u16 = 64,
    /// Of a writer: file data sent and not answered at one time. A reader's is
    /// its buffer.
    window: u32 = 2 * 1024 * 1024,
};

/// A stream as its client knows it. For this module.
pub const Link = struct {
    client: *Client,
    next: ?*Link = null,
    owner: union(enum) {
        reader: *FileReader,
        writer: *FileWriter,
        /// Of `Client.download` and `upload`, while they run.
        download: *transfer.Download,
        upload: *transfer.Upload,
    },
    /// An answer to a `download` came in another call and could not be kept.
    lost: bool = false,

    pub fn attach(link: *Link) void {
        link.next = link.client.streams;
        link.client.streams = link;
    }

    pub fn unlink(link: *Link) void {
        var at = &link.client.streams;
        while (at.*) |other| : (at = &other.next) {
            if (other == link) {
                at.* = link.next;
                return;
            }
        }
    }

    /// Whether it is a stream over this file.
    pub fn isStreamOf(link: *const Link, file: File) bool {
        const handle = switch (link.owner) {
            .reader => |r| &r.download.handle,
            .writer => |w| &w.upload.handle,
            .download, .upload => return false,
        };
        return std.mem.eql(u8, handle.slice(), file.handle.slice());
    }

    /// Lets go of the client: requests are abandoned, the stream says `Closed`.
    pub fn detach(link: *Link) void {
        link.unlink();
        switch (link.owner) {
            .reader => |r| {
                r.download.abandon(&r.link.?.client.session);
                r.dead = true;
                r.err = error.Closed;
                r.link = null;
            },
            .writer => |w| {
                w.upload.abandon(&w.link.?.client.session);
                w.err = error.Closed;
                w.link = null;
            },
            // Their own call sees to them.
            .download, .upload => {},
        }
    }

    pub fn take(link: *Link, answer: Session.Answer) bool {
        return switch (link.owner) {
            .reader => |r| r.take(answer),
            .writer => |w| w.take(answer),
            .download => |d| {
                d.hold(answer) catch |err| switch (err) {
                    error.NotOurs => return false,
                    error.OutOfMemory => link.lost = true,
                };
                return true;
            },
            .upload => |u| {
                u.accept(answer) catch return false;
                return true;
            },
        };
    }
};

/// Reads a remote file through `interface`, asking for what lies ahead.
///
/// **Memory.** The buffer is the caller's and bounds the read-ahead: no more
/// octets are asked for than it has room for. Answers that come out of order
/// wait in memory of the client's allocator, at most `buffer.len` of it; a
/// server that answers in order costs none. With a buffer of several chunks
/// several requests are on the way; 64 KiB and more are worth it.
///
/// **End and change.** `EndOfStream` is what the server calls the end at the
/// moment it is asked. Reading again after it asks again, so what was appended
/// meanwhile comes then. A short answer is no end: the rest is asked for. What
/// is delivered is one run of octets from `offset` on without a gap, but a
/// file that is written at meanwhile may give a mix of old and new.
///
/// **Failure.** `error.ReadFailed`, and `err` says why. A refusal of the server
/// (`refusal` has its words) comes after the octets before it, and stays until
/// `seekTo`. A failed read of the transport may be tried again, if the client's
/// `Reader` allows it: the requests are still on the way.
pub const FileReader = struct {
    interface: Reader,
    link: ?Link,
    download: transfer.Download,
    /// Where `download` began.
    start: u64,
    /// The end has been told: the next read asks again.
    at_end: bool = false,
    /// Nothing more until `seekTo`.
    dead: bool = false,
    /// Why the last call failed.
    err: ?Error = null,
    /// With a refusal in `err`.
    refusal: Refusal = .{},

    /// `buffer` must not be empty and, like `client`, must outlive the reader.
    pub fn init(r: *FileReader, client: *Client, file: File, buffer: []u8, options: Options) Allocator.Error!void {
        std.debug.assert(buffer.len != 0);
        const len: u32 = std.math.cast(u32, buffer.len) orelse std.math.maxInt(u32);
        const chunk = @min(options.chunk orelse @max(len / 8, 4096), len);
        r.* = .{
            .interface = .{
                .vtable = &.{ .stream = stream, .discard = discard, .readVec = readVec },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
            .link = .{ .client = client, .owner = .{ .reader = r } },
            .download = try .init(client.gpa, &client.session, file.handle, .{
                .offset = options.offset,
                .chunk = chunk,
                .requests = options.requests,
                .window = len,
            }),
            .start = options.offset,
        };
        r.link.?.attach();
    }

    /// Answers still to come are dropped when they do.
    pub fn deinit(r: *FileReader) void {
        if (r.link) |*link| link.detach();
        r.download.deinit();
        r.* = undefined;
    }

    /// The offset of the next octet `interface` gives.
    pub fn pos(r: *const FileReader) u64 {
        return r.start + r.download.delivered - r.interface.bufferedLen();
    }

    /// Goes on at `offset`. Within what is buffered nothing is lost or asked
    /// again; else the read-ahead is dropped. Ends a refusal.
    pub fn seekTo(r: *FileReader, offset: u64) error{Closed}!void {
        const link = if (r.link) |*l| l else return error.Closed;
        const at = r.pos();
        if (!r.dead and offset >= at and offset - at <= r.interface.bufferedLen()) {
            r.interface.toss(@intCast(offset - at));
            return;
        }
        r.download.abandon(&link.client.session);
        r.interface.seek = 0;
        r.interface.end = 0;
        r.anew(offset);
        r.dead = false;
        r.err = null;
    }

    fn anew(r: *FileReader, offset: u64) void {
        r.download.restart(offset);
        r.start = offset;
        r.at_end = false;
    }

    /// An answer, to whoever it belongs. Octets are appended to the buffer and
    /// nothing is moved: what a `peek` gave stays.
    fn take(r: *FileReader, answer: Session.Answer) bool {
        const i = &r.interface;
        var sink: Writer = .fixed(i.buffer[i.end..]);
        r.download.accept(answer, &sink) catch |err| switch (err) {
            error.NotOurs => return false,
            error.OutOfMemory => {
                // The answer is gone with it.
                r.download.abandon(&r.link.?.client.session);
                r.dead = true;
                r.err = error.OutOfMemory;
            },
        };
        i.end += sink.end;
        return true;
    }

    /// Octets asked for and not yet in the buffer.
    fn reserved(r: *const FileReader) usize {
        return @intCast(r.download.next - (r.start + r.download.delivered));
    }

    /// Sets how far `download` may ask, moving what is buffered to the front
    /// when the room behind it is short.
    fn makeRoom(r: *FileReader) void {
        const i = &r.interface;
        const d = &r.download;
        const chunk = d.chunk;
        var free = i.buffer.len - i.end - r.reserved();
        if (i.seek != 0 and (i.seek == i.end or free < chunk)) {
            const kept = i.end - i.seek;
            @memmove(i.buffer[0..kept], i.buffer[i.seek..i.end]);
            free += i.seek;
            i.seek = 0;
            i.end = kept;
        }
        // Whole chunks, so that a slow consumer does not make tiny requests.
        const ask = if (d.count == 0 and free < chunk) free else free - free % chunk;
        d.stop = d.next +| ask;
    }

    fn pump(r: *FileReader, c: *Client) Error!void {
        r.makeRoom();
        r.download.pump(&c.session, c.writer) catch |err| return Client.requestError(err);
        c.writer.flush() catch {
            c.session.fail();
            return error.WriteFailed;
        };
    }

    /// Appends at least one octet to the buffer.
    fn fill(r: *FileReader) Reader.Error!void {
        if (r.dead) return error.ReadFailed;
        const c = (if (r.link) |*l| l else return error.ReadFailed).client;
        if (r.at_end) {
            r.download.abandon(&c.session);
            r.anew(r.start + r.download.delivered);
        }
        const d = &r.download;
        const had = d.delivered;
        while (d.delivered == had) {
            switch (d.outcome) {
                .running => {},
                .end_of_file, .complete => {
                    r.at_end = true;
                    return error.EndOfStream;
                },
                .refused => {
                    r.refusal = d.refusal;
                    c.last_refusal = d.refusal;
                    r.err = d.refusal.toError();
                    r.dead = true;
                    return error.ReadFailed;
                },
                // The room is reserved before it is asked for.
                .sink_failed => unreachable,
            }
            r.pump(c) catch |err| return r.failed(err);
            _ = c.step() catch |err| return r.failed(err);
            if (r.dead) return error.ReadFailed;
        }
        // Ahead again. A failure here is told by the next call.
        if (!d.finished()) r.pump(c) catch |err| {
            r.err = err;
        };
    }

    fn failed(r: *FileReader, err: Error) Reader.Error {
        r.err = err;
        return error.ReadFailed;
    }

    fn readVec(i: *Reader, data: [][]u8) Reader.Error!usize {
        _ = data;
        const r: *FileReader = @alignCast(@fieldParentPtr("interface", i));
        try r.fill();
        return 0;
    }

    fn stream(i: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const r: *FileReader = @alignCast(@fieldParentPtr("interface", i));
        if (i.seek == i.end) try r.fill();
        const n = try w.write(limit.sliceConst(i.buffer[i.seek..i.end]));
        i.seek += n;
        return n;
    }

    // The default one streams the buffer into itself.
    fn discard(i: *Reader, limit: std.Io.Limit) Reader.Error!usize {
        const r: *FileReader = @alignCast(@fieldParentPtr("interface", i));
        if (i.seek == i.end) try r.fill();
        const n = limit.minInt(i.end - i.seek);
        i.seek += n;
        return n;
    }
};

/// Writes a remote file through `interface`, without waiting for each answer.
///
/// **Memory.** The buffer is the caller's and gathers small writes; it may be
/// empty, every write is a request then. Beside it one chunk and the lengths of
/// the requests on the way: data that has been sent is not kept.
///
/// **What is written.** `flush` returns when the server has said yes to every
/// octet (it is not on the disk yet: `Client.fsync`). What `write` took without
/// an error is only on its way.
///
/// **Failure.** `error.WriteFailed`, and `err` says why, at the first write that
/// leaves the buffer, the next `flush` or `Client.close` of the file, and at
/// every one after: the writer is done for. `confirmed()` says up to where the
/// file is good; behind it there may be octets and holes. Make a new writer at
/// that offset to go on.
///
/// `deinit` drops what was not flushed.
pub const FileWriter = struct {
    interface: Writer,
    link: ?Link,
    upload: transfer.Upload,
    /// Where `upload` began.
    start: u64,
    err: ?Error = null,
    /// With a refusal in `err`.
    refusal: Refusal = .{},

    /// `buffer` and `client` must outlive the writer.
    pub fn init(w: *FileWriter, client: *Client, file: File, buffer: []u8, options: Options) Allocator.Error!void {
        w.* = .{
            .interface = .{ .vtable = &.{ .drain = drain, .flush = flush }, .buffer = buffer },
            .link = .{ .client = client, .owner = .{ .writer = w } },
            .upload = try .init(client.gpa, &client.session, file.handle, .{
                .offset = options.offset,
                .chunk = options.chunk,
                .requests = options.requests,
                .window = options.window,
            }),
            .start = options.offset,
        };
        w.link.?.attach();
    }

    pub fn deinit(w: *FileWriter) void {
        if (w.link) |*link| link.detach();
        w.upload.deinit();
        w.* = undefined;
    }

    /// The offset of the next octet written to `interface`.
    pub fn pos(w: *const FileWriter) u64 {
        return w.upload.next +| w.interface.end;
    }

    /// The file is good up to here: every octet before it, from where the
    /// writer began or last sought to, has had a yes.
    pub fn confirmed(w: *const FileWriter) u64 {
        return w.start + w.upload.confirmed;
    }

    /// Flushes, then goes on at `offset`.
    pub fn seekTo(w: *FileWriter, offset: u64) Writer.Error!void {
        try w.interface.flush();
        w.upload.next = offset;
        w.upload.confirmed = 0;
        w.start = offset;
    }

    /// Flushes what can be, and tells what was lost, or `Closed`. For
    /// `Client.close`.
    pub fn finish(w: *FileWriter) ?Error {
        w.interface.flush() catch {};
        return w.err;
    }

    fn take(w: *FileWriter, answer: Session.Answer) bool {
        w.upload.accept(answer) catch return false;
        return true;
    }

    fn failed(w: *FileWriter, err: Error) Writer.Error {
        w.err = err;
        return error.WriteFailed;
    }

    /// The client, unless the writer has failed. A refusal that came in during
    /// another call is told here, once all that was sent before it is answered.
    fn live(w: *FileWriter) Writer.Error!*Client {
        if (w.err != null) return error.WriteFailed;
        const c = (if (w.link) |*l| l else return error.WriteFailed).client;
        if (!w.upload.failing) return c;
        while (!w.upload.finished()) _ = c.step() catch |err| return w.failed(err);
        w.refusal = w.upload.refusal;
        c.last_refusal = w.upload.refusal;
        return w.failed(w.upload.refusal.toError());
    }

    /// One WRITE, as soon as there is a place for it.
    fn request(w: *FileWriter, data: []const u8) Writer.Error!void {
        const u = &w.upload;
        var c = try w.live();
        if (data.len > std.math.maxInt(u64) - u.next) return w.failed(error.OffsetTooLarge);
        while (u.full() or c.session.available() == 0) {
            _ = c.step() catch |err| return w.failed(err);
            c = try w.live();
        }
        u.send(&c.session, c.writer, data) catch |err| return w.failed(Client.requestError(err));
    }

    /// Cuts `bytes` into chunks; a piece smaller than one waits in `staging`.
    fn put(w: *FileWriter, bytes: []const u8) Writer.Error!void {
        const u = &w.upload;
        var rest = bytes;
        while (rest.len != 0) {
            if (u.staged == 0 and rest.len >= u.staging.len) {
                try w.request(rest[0..u.staging.len]);
                rest = rest[u.staging.len..];
                continue;
            }
            const n = @min(rest.len, u.staging.len - u.staged);
            @memcpy(u.staging[u.staged..][0..n], rest[0..n]);
            u.staged += n;
            rest = rest[n..];
            if (u.staged == u.staging.len) try w.sendStaged();
        }
    }

    fn sendStaged(w: *FileWriter) Writer.Error!void {
        const u = &w.upload;
        if (u.staged == 0) return;
        try w.request(u.staging[0..u.staged]);
        u.staged = 0;
    }

    fn transmit(w: *FileWriter, c: *Client) Writer.Error!void {
        c.writer.flush() catch {
            c.session.fail();
            return w.failed(error.WriteFailed);
        };
    }

    fn drain(i: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const w: *FileWriter = @alignCast(@fieldParentPtr("interface", i));
        const c = try w.live();
        c.takeReadAhead() catch |err| return w.failed(err);
        try w.put(i.buffered());
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |part| {
            try w.put(part);
            n += part.len;
        }
        for (0..splat) |_| {
            try w.put(data[data.len - 1]);
            n += data[data.len - 1].len;
        }
        try w.sendStaged();
        i.end = 0;
        try w.transmit(c);
        return n;
    }

    fn flush(i: *Writer) Writer.Error!void {
        const w: *FileWriter = @alignCast(@fieldParentPtr("interface", i));
        var c = try w.live();
        if (i.end != 0) _ = try drain(i, &.{""}, 1);
        while (w.upload.count != 0) {
            _ = c.step() catch |err| return w.failed(err);
            c = try w.live();
        }
    }
};
