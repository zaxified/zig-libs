// SPDX-License-Identifier: MIT

//! Blocking calls over a byte stream that somebody else opened.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const wire = @import("wire.zig");
const transfer = @import("transfer.zig");
const stream = @import("stream.zig");
const Session = @import("session.zig").Session;
const RequestId = @import("session.zig").RequestId;
const Refusal = @import("refusal.zig").Refusal;
const RemoteError = @import("refusal.zig").RemoteError;
const Attributes = wire.Attributes;
const Request = wire.Request;
const Response = wire.Response;

/// An open file of the server. A value: copies name the same open file.
pub const File = struct { handle: wire.Handle };

/// An open directory and the names the server has sent of it so far.
pub const Dir = struct {
    handle: wire.Handle,
    batch: []u8 = &.{},
    names: wire.NameIterator = .{ .cursor = .{ .rest = "" } },
    ended: bool = false,
    /// The listing cannot go on: every further `readDir` returns this.
    broken: ?error{ OutOfMemory, ReadFailed, UnexpectedAnswer } = null,
};

/// How a transfer is watched, and stopped.
pub const Progress = struct {
    /// Octets the sink has (download) or the server has said yes to (upload),
    /// counted from the transfer's offset without a gap. Right after an error
    /// too: `offset + confirmed` is where to go on.
    confirmed: u64 = 0,
    /// Called whenever `confirmed` has grown. `@fieldParentPtr` leads to what
    /// is around the `Progress`.
    callback: ?*const fn (*Progress) Control = null,

    pub const Control = enum { go_on, stop };
};

pub const TransferOptions = struct {
    /// Where in the remote file to begin.
    offset: u64 = 0,
    /// How many octets at most; `null` is "to the end". What a download
    /// brings without it is for the server to say: it may never end.
    length: ?u64 = null,
    /// File data in one request; `null` is what the server takes.
    chunk: ?u32 = null,
    /// Requests at one time. `Options.max_outstanding` holds as well.
    requests: u16 = 64,
    /// File data under way at one time. Out of order it waits in memory.
    window: u32 = 2 * 1024 * 1024,
    progress: ?*Progress = null,

    fn inner(o: TransferOptions) transfer.Options {
        return .{ .offset = o.offset, .length = o.length, .chunk = o.chunk, .requests = o.requests, .window = o.window };
    }
};

/// One owner, one call at a time: no lock and no thread of its own. For several
/// tasks there is `Connection`, which has a client for each; several transfers
/// at once in one task are made of `Session`, `Download` and `Upload`.
///
/// **Waiting.** Every call waits for its answer, and a call that finds no
/// place for its request, because abandoned ones (`error.Stopped`, a failed
/// transfer) still hold them all, first waits for one of their answers. The
/// client has no clock: a server that never answers ends as a read timeout of
/// the caller's `Reader`, which arrives as `error.ReadFailed`, or not at all
/// when the caller has set none.
///
/// **A failed read** leaves the client usable if the `Reader` is: the
/// abandoned answer is dropped when it comes. A cancelation reaches the client
/// as `error.ReadFailed` too; its reason is with the caller's reader. A failed
/// write ends the session (`error.SessionBroken` from then on).
pub const Client = struct {
    gpa: Allocator,
    reader: *Reader,
    writer: *Writer,
    session: Session,
    /// The last no of the server: its code and its words.
    last_refusal: Refusal = .{},
    /// The `FileReader`s and `FileWriter`s that are open, and the transfers
    /// that run: who an answer may be for, besides the call that waits.
    streams: ?*stream.Link = null,

    pub const Options = struct {
        max_packet: u32 = 256 * 1024,
        max_outstanding: u16 = 64,
        /// Ask for `limits@openssh.com` when the server has it: one round trip
        /// more at the start, chunks of 255 KiB instead of 32 from OpenSSH.
        ask_limits: bool = true,
    };

    /// What any call may end with, whatever it asks.
    pub const TransportError = Session.FeedError || Request.CheckError || error{
        /// The caller's reader or writer failed.
        ReadFailed,
        WriteFailed,
        /// The server closed the stream.
        ConnectionClosed,
        UnsupportedExtension,
        PacketTooLarge,
        /// The file data would end behind the last offset there is, 2^64 - 1.
        /// Nothing of the part that does not fit was sent.
        OffsetTooLarge,
    };
    pub const Error = TransportError || RemoteError;
    pub const InitError = Error || Session.InitError || error{
        /// The reader has no buffer. One octet is enough; 32 KiB and more save copying.
        UnbufferedReader,
    };

    /// Greets the server. `reader` and `writer` are the caller's and have to
    /// outlive the client; the writer is flushed whenever the client waits.
    pub fn init(gpa: Allocator, reader: *Reader, writer: *Writer, options: Options) InitError!Client {
        if (reader.buffer.len == 0) return error.UnbufferedReader;
        var c: Client = .{
            .gpa = gpa,
            .reader = reader,
            .writer = writer,
            .session = try .init(gpa, .{ .max_packet = options.max_packet, .max_outstanding = options.max_outstanding }),
        };
        errdefer c.session.deinit();
        c.session.start(writer) catch return error.WriteFailed;
        while (try c.step() != .ready) {}
        if (options.ask_limits and c.session.supports(.limits)) {
            if (c.call(.limits)) |response| {
                c.session.applyLimits(try wire.Limits.parse(response.extended));
            } else |err| switch (err) {
                // It has said it can, and cannot: 32 KiB it is.
                error.RemoteFailure, error.UnsupportedOperation, error.PermissionDenied => {},
                else => return err,
            }
        }
        return c;
    }

    /// Frees memory. The stream stays open, and the server forgets the open
    /// handles when it is closed.
    pub fn deinit(c: *Client) void {
        while (c.streams) |link| link.detach();
        c.session.deinit();
        c.* = undefined;
    }

    pub fn supports(c: *const Client, e: wire.Extension) bool {
        return c.session.supports(e);
    }

    // ── the exchange ────────────────────────────────────────────────────────

    /// The next event that is nobody else's: an answer to a `FileReader`, a
    /// `FileWriter` or a transfer is taken by it, and only told as `.dropped`,
    /// a place that is free again. For this module.
    pub fn step(c: *Client) TransportError!Session.Event {
        return c.stepOf(null);
    }

    /// `step` of a transfer, which gets the answers to itself as `.answer`.
    fn stepOf(c: *Client, me: ?*const stream.Link) TransportError!Session.Event {
        while (true) {
            var bytes: []const u8 = c.reader.buffered();
            const had = bytes.len;
            const fed = c.session.feed(&bytes);
            c.reader.toss(had - bytes.len);
            if (try fed) |event| {
                if (event == .orphan) {
                    // Its answer has just freed a place.
                    const id = try c.send(.{ .close = event.orphan.slice() });
                    c.session.abandon(id);
                    continue;
                }
                if (event == .answer) {
                    var next = c.streams;
                    while (next) |link| : (next = link.next) {
                        if (link != me and link.take(event.answer)) return .{ .dropped = event.answer.id };
                    }
                }
                return event;
            }
            c.writer.flush() catch {
                c.session.fail();
                return error.WriteFailed;
            };
            // All is taken: begin at the front, or what is left of the buffer
            // gets shorter with every read.
            c.reader.seek = 0;
            c.reader.end = 0;
            c.reader.fillMore() catch |err| switch (err) {
                error.EndOfStream => return error.ConnectionClosed,
                error.ReadFailed => return error.ReadFailed,
            };
        }
    }

    fn send(c: *Client, request: Request) TransportError!RequestId {
        while (c.session.available() == 0) _ = try c.step();
        return c.session.request(c.writer, request, 0) catch |err| return requestError(err);
    }

    /// Waits until no READ is on the way: what a `FileReader` asked for goes
    /// into its buffer, which has room for it, what was abandoned is dropped.
    /// Before file data is sent: a server that cannot get rid of its answers
    /// may not read what we send, and then both sides wait. For this module.
    pub fn takeReadAhead(c: *Client) TransportError!void {
        while (c.session.readsOutstanding()) _ = try c.step();
    }

    /// For this module.
    pub fn requestError(err: Session.RequestError) TransportError {
        return switch (err) {
            // `init` waits for the greeting, `send` and `pump` for a place.
            error.NotReady, error.TooManyRequests => error.SessionBroken,
            else => |e| e,
        };
    }

    /// Asks and waits. The answer is one that brings what was asked for, and
    /// borrows until the next call.
    fn call(c: *Client, request: Request) Error!Response {
        const id = try c.send(request);
        errdefer c.session.abandon(id);
        while (true) switch (try c.step()) {
            .answer => |answer| if (answer.id == id) {
                if (answer.response == .status and answer.response.status.code != .ok) {
                    c.last_refusal = .from(answer.response.status);
                    return c.last_refusal.toError();
                }
                return answer.response;
            },
            .ready, .dropped, .orphan => {},
        };
    }

    fn callOne(c: *Client, gpa: Allocator, request: Request) Error![]u8 {
        const response = try c.call(request);
        var it = response.names.iterator();
        const entry = it.next() orelse return error.UnexpectedAnswer;
        return gpa.dupe(u8, entry.name);
    }

    fn callAttributes(c: *Client, request: Request) Error!Attributes {
        var a = (try c.call(request)).attributes;
        // It would borrow from a buffer that the next call overwrites.
        a.extended = .{};
        return a;
    }

    // ── files ───────────────────────────────────────────────────────────────

    pub fn open(c: *Client, path: []const u8, flags: wire.OpenFlags, attributes: Attributes) Error!File {
        const response = try c.call(.{ .open = .{ .path = path, .flags = flags, .attributes = attributes } });
        return .{ .handle = wire.Handle.from(response.handle) catch return error.MalformedPacket };
    }

    /// The file is closed whatever comes back. An error may be the first word
    /// of a write that failed.
    ///
    /// A `FileWriter` of this file is flushed first, and its failure, old or
    /// new, is what `close` returns. Every `FileReader` and `FileWriter` of the
    /// file is closed with it: only `deinit` is left to do with them.
    pub fn close(c: *Client, file: File) Error!void {
        var lost: ?Error = null;
        var next = c.streams;
        while (next) |link| {
            next = link.next;
            if (!link.isStreamOf(file)) continue;
            if (link.owner == .writer) {
                if (link.owner.writer.finish()) |err| lost = lost orelse switch (err) {
                    error.Closed => null, // not while it is in the list
                    else => |e| e,
                };
            }
            link.detach();
        }
        const answered = c.call(.{ .close = file.handle.slice() });
        if (lost) |err| return err;
        _ = try answered;
    }

    /// Fills `buffer` from `offset` on. Fewer octets than it holds: the file ended.
    pub fn readAt(c: *Client, file: File, buffer: []u8, offset: u64) Error!usize {
        var w: Writer = .fixed(buffer);
        const n = c.download(file, &w, .{ .offset = offset, .length = buffer.len }) catch |err| switch (err) {
            // The sink holds `length` octets, and nobody can stop this one.
            error.SinkFailed, error.Stopped => return error.UnexpectedAnswer,
            else => |e| return e,
        };
        return @intCast(n);
    }

    pub fn writeAt(c: *Client, file: File, data: []const u8, offset: u64) Error!void {
        if (data.len > std.math.maxInt(u64) - offset) return error.OffsetTooLarge;
        var r: Reader = .fixed(data);
        _ = c.upload(file, &r, .{ .offset = offset }) catch |err| switch (err) {
            error.SourceFailed, error.Stopped => return error.UnexpectedAnswer,
            else => |e| return e,
        };
    }

    pub const DownloadError = Error || error{
        /// `sink` failed; the reason is with it.
        SinkFailed,
        /// `Progress.callback` said so.
        Stopped,
    };

    /// Reads from `file` into `sink`, in order, with many requests at once.
    /// Gives the number of octets: fewer than `length` when the file ended.
    /// `sink` is not flushed.
    ///
    /// `sink` may use this client, as the `interface` of a `FileWriter` does:
    /// what it is given stays valid meanwhile. It costs a copy, which the
    /// writers of `std` for memory and local files are spared.
    pub fn download(c: *Client, file: File, sink: *Writer, options: TransferOptions) DownloadError!u64 {
        var d: transfer.Download = try .init(c.gpa, &c.session, file.handle, options.inner());
        defer d.deinit();
        defer d.abandon(&c.session);
        var link: stream.Link = .{ .client = c, .owner = .{ .download = &d } };
        link.attach();
        defer link.unlink();
        const simple = neverCallsBack(sink);
        if (options.progress) |p| p.confirmed = 0;
        while (true) {
            // What came during another call, from within the sink or the
            // callback.
            d.settle(sink);
            try report(options.progress, d.delivered);
            if (link.lost) return error.OutOfMemory;
            if (d.finished()) break;
            // The callback may have taken in more.
            if (d.ready()) continue;
            d.pump(&c.session, c.writer) catch |err| return requestError(err);
            switch (try c.stepOf(&link)) {
                .answer => |answer| (if (simple) d.accept(answer, sink) else d.hold(answer)) catch |err| switch (err) {
                    error.NotOurs => return error.UnexpectedAnswer,
                    error.OutOfMemory => return error.OutOfMemory,
                },
                .ready, .dropped, .orphan => {},
            }
        }
        switch (d.outcome) {
            .refused => {
                c.last_refusal = d.refusal;
                return d.refusal.toError();
            },
            .sink_failed => return error.SinkFailed,
            .running, .complete, .end_of_file => return d.delivered,
        }
    }

    /// Whether `sink` is one of those writers of `std` that only put octets
    /// into memory or a local file.
    fn neverCallsBack(sink: *const Writer) bool {
        const known = [_]*const Writer.VTable{
            Writer.fixed(&.{}).vtable,
            Writer.Allocating.init(std.heap.page_allocator).writer.vtable, // global-alloc-ok: only the address of its vtable is taken, nothing is allocated
            std.Io.File.Writer.initInterface(&.{}).vtable,
        };
        return std.mem.findScalar(*const Writer.VTable, &known, sink.vtable) != null;
    }

    pub const UploadError = Error || error{
        /// `source` failed; the reason is with it.
        SourceFailed,
        /// `Progress.callback` said so.
        Stopped,
    };

    /// Writes `source` into `file` until its end, with many requests at once,
    /// and gives the number of octets. After an error the file is good up to
    /// `offset + Progress.confirmed`; later parts may have been written, so
    /// go on from there, or cut the file there.
    ///
    /// Everything has been answered when this returns without an error, but
    /// is not on the disk: that is `fsync`. A slow `source` is waited for.
    ///
    /// `source` may use this client, as the `interface` of a `FileReader`
    /// does. Every READ it has made is waited for before the next WRITE goes
    /// out.
    pub fn upload(c: *Client, file: File, source: *Reader, options: TransferOptions) UploadError!u64 {
        var u: transfer.Upload = try .init(c.gpa, &c.session, file.handle, options.inner());
        defer u.deinit();
        defer u.abandon(&c.session);
        var link: stream.Link = .{ .client = c, .owner = .{ .upload = &u } };
        link.attach();
        defer link.unlink();
        if (options.progress) |p| p.confirmed = 0;
        while (true) {
            u.settle();
            try report(options.progress, u.confirmed);
            if (u.finished()) break;
            if (u.sending()) {
                if (u.stage(source)) continue;
                if (u.staged != 0 and c.session.readsOutstanding()) {
                    try c.takeReadAhead();
                    continue;
                }
                if (u.staged != 0 and c.session.available() != 0) {
                    u.sendStaged(&c.session, c.writer) catch |err| return requestError(err);
                    continue;
                }
            }
            switch (try c.stepOf(&link)) {
                .answer => |answer| u.accept(answer) catch return error.UnexpectedAnswer,
                .ready, .dropped, .orphan => {},
            }
        }
        switch (u.outcome) {
            .refused => {
                c.last_refusal = u.refusal;
                return u.refusal.toError();
            },
            .source_failed => return error.SourceFailed,
            // Where offsets end, a chunk of nothing looks like the end of the
            // source.
            .running, .complete => return if (options.length != 0 and u.next == std.math.maxInt(u64)) error.OffsetTooLarge else u.confirmed,
        }
    }

    fn report(progress: ?*Progress, confirmed: u64) error{Stopped}!void {
        const p = progress orelse return;
        if (p.confirmed == confirmed) return;
        p.confirmed = confirmed;
        const callback = p.callback orelse return;
        if (callback(p) == .stop) return error.Stopped;
    }

    /// `open`, `download`, `close`.
    pub fn downloadFile(c: *Client, path: []const u8, sink: *Writer, options: TransferOptions) DownloadError!u64 {
        const file = try c.open(path, .{ .read = true }, .{});
        const n = c.download(file, sink, options) catch |err| {
            c.closeQuietly(file);
            return err;
        };
        try c.close(file);
        return n;
    }

    /// `open`, `upload`, `close`. Makes the file when it is not there. From
    /// offset 0 an old one is emptied first; from another offset it is gone on
    /// with, and what is behind the new end stays.
    pub fn uploadFile(c: *Client, path: []const u8, source: *Reader, attributes: Attributes, options: TransferOptions) UploadError!u64 {
        const file = try c.open(path, .{ .write = true, .create = true, .truncate = options.offset == 0 }, attributes);
        const n = c.upload(file, source, options) catch |err| {
            c.closeQuietly(file);
            return err;
        };
        try c.close(file);
        return n;
    }

    /// After an error that is to be told: `last_refusal` stays what it was.
    fn closeQuietly(c: *Client, file: File) void {
        const id = c.send(.{ .close = file.handle.slice() }) catch return;
        c.session.abandon(id);
        c.writer.flush() catch c.session.fail();
    }

    // ── attributes ──────────────────────────────────────────────────────────

    /// Of what `path` leads to, links followed. `extended` is always empty here.
    pub fn stat(c: *Client, path: []const u8) Error!Attributes {
        return c.callAttributes(.{ .stat = path });
    }

    /// Of `path` itself, a link too.
    pub fn lstat(c: *Client, path: []const u8) Error!Attributes {
        return c.callAttributes(.{ .lstat = path });
    }

    pub fn fstat(c: *Client, file: File) Error!Attributes {
        return c.callAttributes(.{ .fstat = file.handle.slice() });
    }

    /// Sets what is not `null`; `size` cuts or lengthens the file.
    pub fn setstat(c: *Client, path: []const u8, attributes: Attributes) Error!void {
        _ = try c.call(.{ .setstat = .{ .path = path, .attributes = attributes } });
    }

    pub fn fsetstat(c: *Client, file: File, attributes: Attributes) Error!void {
        _ = try c.call(.{ .fsetstat = .{ .handle = file.handle.slice(), .attributes = attributes } });
    }

    /// `setstat` of a link itself (`lsetstat@openssh.com`).
    pub fn lsetstat(c: *Client, path: []const u8, attributes: Attributes) Error!void {
        _ = try c.call(.{ .lsetstat = .{ .path = path, .attributes = attributes } });
    }

    pub fn statvfs(c: *Client, path: []const u8) Error!wire.StatVfs {
        return wire.StatVfs.parse((try c.call(.{ .statvfs = path })).extended);
    }

    pub fn fstatvfs(c: *Client, file: File) Error!wire.StatVfs {
        return wire.StatVfs.parse((try c.call(.{ .fstatvfs = file.handle.slice() })).extended);
    }

    // ── names ───────────────────────────────────────────────────────────────

    /// A file, not a directory.
    pub fn remove(c: *Client, path: []const u8) Error!void {
        _ = try c.call(.{ .remove = path });
    }

    /// Fails when `new` exists (the draft; OpenSSH keeps to it).
    pub fn rename(c: *Client, old: []const u8, new: []const u8) Error!void {
        _ = try c.call(.{ .rename = .{ .old = old, .new = new } });
    }

    /// rename(2): puts `old` in the place of `new` in one step.
    pub fn posixRename(c: *Client, old: []const u8, new: []const u8) Error!void {
        _ = try c.call(.{ .posix_rename = .{ .old = old, .new = new } });
    }

    pub fn hardlink(c: *Client, old: []const u8, new: []const u8) Error!void {
        _ = try c.call(.{ .hardlink = .{ .old = old, .new = new } });
    }

    /// Makes `link`, which leads to `target`. Sent as OpenSSH reads it; a
    /// server that follows the draft to the letter would swap the two.
    pub fn symlink(c: *Client, target: []const u8, link: []const u8) Error!void {
        _ = try c.call(.{ .symlink = .{ .target = target, .link = link } });
    }

    /// Where the link leads, as it is written in it. The caller frees.
    pub fn readlink(c: *Client, gpa: Allocator, path: []const u8) Error![]u8 {
        return c.callOne(gpa, .{ .readlink = path });
    }

    /// The absolute path; `"."` gives the directory one begins in. The caller frees.
    pub fn realpath(c: *Client, gpa: Allocator, path: []const u8) Error![]u8 {
        return c.callOne(gpa, .{ .realpath = path });
    }

    /// `realpath` that knows `~` and `~user`. For OpenSSH `~` is the directory
    /// the server was started in, as a rule the user's home but not always:
    /// see `homeDirectory`. The caller frees.
    pub fn expandPath(c: *Client, gpa: Allocator, path: []const u8) Error![]u8 {
        return c.callOne(gpa, .{ .expand_path = path });
    }

    /// The home of `user`, or with `""` one's own. The caller frees.
    pub fn homeDirectory(c: *Client, gpa: Allocator, user: []const u8) Error![]u8 {
        return c.callOne(gpa, .{ .home_directory = user });
    }

    // ── directories ─────────────────────────────────────────────────────────

    pub fn mkdir(c: *Client, path: []const u8, attributes: Attributes) Error!void {
        _ = try c.call(.{ .mkdir = .{ .path = path, .attributes = attributes } });
    }

    /// `mkdir` of every part of `path` that is missing. No error when all is there.
    pub fn makePath(c: *Client, path: []const u8) (Error || error{
        /// A part of the path is there and is no directory.
        NotDir,
    })!void {
        var end: usize = 0;
        while (end < path.len) {
            const start = std.mem.findNonePos(u8, path, end, "/") orelse return;
            end = std.mem.findScalarPos(u8, path, start, '/') orelse path.len;
            const part = path[0..end];
            if (c.stat(part)) |a| {
                if (a.kind() != .directory and a.kind() != .unknown) return error.NotDir;
                continue;
            } else |err| if (err != error.NoSuchFile) return err;
            c.mkdir(part, .{}) catch |err| {
                // Somebody else may have made it meanwhile.
                const refusal = c.last_refusal;
                const a = c.stat(part) catch {
                    c.last_refusal = refusal;
                    return err;
                };
                if (a.kind() != .directory) return error.NotDir;
            };
        }
    }

    pub fn rmdir(c: *Client, path: []const u8) Error!void {
        _ = try c.call(.{ .rmdir = path });
    }

    /// Give it to `closeDir` in the end.
    pub fn openDir(c: *Client, path: []const u8) Error!Dir {
        const response = try c.call(.{ .opendir = path });
        return .{ .handle = wire.Handle.from(response.handle) catch return error.MalformedPacket };
    }

    /// The next name, or `null` at the end. It borrows from `dir` until the
    /// next `readDir` of the same `dir`; other calls may come between.
    ///
    /// `.` and `..` are left out. Every other name comes as the server sent
    /// it: ask `Entry.isPlain` before it becomes a part of a local path. The
    /// listing ends when the server says so, or sends a packet without names;
    /// one that never ends is for the caller to stop. Three packets in a row
    /// with no name but `.` and `..` are `UnexpectedAnswer`: the caller would
    /// get no chance to stop.
    ///
    /// The server does not send a name twice. So when a batch is asked for and
    /// does not arrive (`ReadFailed`) or cannot be kept (`OutOfMemory`), the
    /// listing is broken: every further call returns the same error, and only
    /// `closeDir` is left to do.
    pub fn readDir(c: *Client, dir: *Dir) Error!?wire.Entry {
        if (dir.broken) |err| return err;
        // Packets this call has had that brought no name.
        var barren: u8 = 0;
        while (true) {
            while (dir.names.next()) |entry| {
                if (std.mem.eql(u8, entry.name, ".") or std.mem.eql(u8, entry.name, "..")) continue;
                return entry;
            }
            if (dir.ended) return null;
            // `.` and `..`, one in a packet each, are all an honest server has.
            if (barren == 3) {
                dir.broken = error.UnexpectedAnswer;
                return error.UnexpectedAnswer;
            }
            barren += 1;
            // A wait for a free place loses nothing: before the request.
            while (c.session.available() == 0) _ = try c.step();
            const response = c.call(.{ .readdir = dir.handle.slice() }) catch |err| switch (err) {
                error.EndOfFile => {
                    dir.ended = true;
                    return null;
                },
                // The server has gone on, or may have: the names are lost.
                error.OutOfMemory, error.ReadFailed => |e| {
                    dir.broken = e;
                    return e;
                },
                else => |e| return e,
            };
            const names = response.names;
            if (names.count == 0) {
                dir.ended = true;
                return null;
            }
            if (dir.batch.len < names.bytes.len) {
                // Nothing of the old batch is needed any more.
                const bigger = c.gpa.alloc(u8, names.bytes.len) catch |err| {
                    dir.broken = err;
                    return err;
                };
                c.gpa.free(dir.batch);
                dir.batch = bigger;
            }
            @memcpy(dir.batch[0..names.bytes.len], names.bytes);
            dir.names = (wire.Names{ .count = names.count, .bytes = dir.batch[0..names.bytes.len] }).iterator();
        }
    }

    /// Frees `dir` in any case.
    pub fn closeDir(c: *Client, dir: *Dir) Error!void {
        defer {
            c.gpa.free(dir.batch);
            dir.* = undefined;
        }
        _ = try c.call(.{ .close = dir.handle.slice() });
    }

    // ── trees ───────────────────────────────────────────────────────────────

    /// Everything under `path`, itself first and a directory before what is in
    /// it. `deinit` it in the end. **A link is told of and never walked
    /// through**, `path` itself included. The tree may change meanwhile; what
    /// comes and goes is seen or not.
    pub fn walk(c: *Client, path: []const u8, options: TreeOptions) Allocator.Error!Walker {
        return .{ .tree = try .init(c, path, options) };
    }

    /// Removes `path` and everything under it: files, links and not what they
    /// lead to, directories. Something that is gone already is no error, but
    /// for `path` itself. After an error a part of it is gone.
    ///
    /// `path` must not end in `.` or `..` or be `/` or empty (`UnsafeName`):
    /// all in it would be removed, and then it could not be itself.
    ///
    /// Version 3 knows paths only. Each directory is looked at (`lstat`) before
    /// it is entered; who can put a link in its place at the server between the
    /// two requests can turn the way elsewhere. Where such people have access,
    /// remove at the server.
    pub fn removeAll(c: *Client, path: []const u8, options: TreeOptions) TreeError!void {
        var t: Tree = try .init(c, path, options);
        defer t.deinit();
        const name = t.path.items[if (std.mem.findScalarLast(u8, t.path.items, '/')) |i| i + 1 else 0..];
        for ([_][]const u8{ "", ".", ".." }) |bad| if (std.mem.eql(u8, name, bad)) return error.UnsafeName;
        if (!try t.enter()) return c.remove(t.path.items);
        while (t.top()) |level| {
            if (try t.next()) |entry| {
                if (entry.attributes.kind() == .directory) {
                    const entered = t.enter() catch |err| if (err == error.NoSuchFile) continue else return err;
                    if (entered) continue;
                }
                if (c.remove(t.path.items)) |_| {
                    level.removed = true;
                } else |err| if (err != error.NoSuchFile) return err;
                continue;
            }
            const removed = level.removed;
            t.leave();
            if (c.rmdir(t.path.items)) |_| {
                if (t.top()) |parent| parent.removed = true;
            } else |err| switch (err) {
                error.NoSuchFile => {},
                // A listing may leave out names when others are removed under
                // it. Once more, as long as that gets something done.
                error.RemoteFailure => if (!removed or !try t.enter()) return err,
                else => return err,
            }
        }
    }

    // ── extensions ──────────────────────────────────────────────────────────

    /// Waits until the file is on the disk (`fsync@openssh.com`).
    pub fn fsync(c: *Client, file: File) Error!void {
        _ = try c.call(.{ .fsync = file.handle.slice() });
    }

    pub const CopyOptions = struct {
        from_offset: u64 = 0,
        to_offset: u64 = 0,
        /// `null` is "to the end".
        length: ?u64 = null,
    };

    /// Copies from one open file into another without a way over the network
    /// (`copy-data`). OpenSSH refuses one and the same file on both sides.
    pub fn copyData(c: *Client, from: File, to: File, options: CopyOptions) Error!void {
        // On the wire 0 is "to the end".
        if (options.length == 0) return;
        _ = try c.call(.{ .copy_data = .{
            .from = from.handle.slice(),
            .from_offset = options.from_offset,
            .len = options.length orelse 0,
            .to = to.handle.slice(),
            .to_offset = options.to_offset,
        } });
    }

    pub const IdNames = struct {
        payload: []u8,
        /// In the order of the numbers asked for, empty where the server knows
        /// none. Names are the server's words, for people to read.
        users: wire.NameList,
        groups: wire.NameList,

        pub fn deinit(n: *IdNames, gpa: Allocator) void {
            gpa.free(n.payload);
            n.* = undefined;
        }
    };

    /// The names for numbers in `Attributes.owner` (`users-groups-by-id@openssh.com`).
    /// All must fit in one packet, and the names in the answer: ask for each
    /// number once, and for some thousand at most.
    pub fn usersGroupsById(c: *Client, gpa: Allocator, users: []const u32, groups: []const u32) Error!IdNames {
        const buf = try c.gpa.alloc(u8, (users.len + groups.len) * 4);
        defer c.gpa.free(buf);
        const u = wire.IdList.encode(buf[0 .. users.len * 4], users) catch unreachable; // as long as they are
        const g = wire.IdList.encode(buf[users.len * 4 ..], groups) catch unreachable; // the same
        const response = try c.call(.{ .users_groups_by_id = .{ .users = u, .groups = g } });
        const payload = try gpa.dupe(u8, response.extended);
        errdefer gpa.free(payload);
        const names = try wire.UserGroupNames.parse(payload);
        if (names.users.count() != users.len or names.groups.count() != groups.len) return error.UnexpectedAnswer;
        return .{ .payload = payload, .users = names.users, .groups = names.groups };
    }

    /// Any other extension: `payload` follows its name on the wire. Gives what
    /// follows the id of the answer, nothing when it was a plain yes. The
    /// caller frees. Whether the server has it is in `session.extensions`.
    pub fn extended(c: *Client, gpa: Allocator, name: []const u8, payload: []const u8) Error![]u8 {
        const response = try c.call(.{ .extended = .{ .name = name, .payload = payload } });
        return gpa.dupe(u8, if (response == .extended) response.extended else "");
    }
};

pub const TreeOptions = struct {
    /// Directories one inside the other, the first included. Each is open at
    /// the server while the walk is under it, and a server has only so many
    /// handles; below it is `error.TooDeep`.
    max_depth: u16 = 40,
};

pub const TreeError = Client.Error || error{
    TooDeep,
    /// The server names something that is no name (`Entry.isPlain`): it would
    /// lead out of the tree.
    UnsafeName,
};

/// The open directories of a walk and the path to where it is.
const Tree = struct {
    client: *Client,
    max_depth: u16,
    path: std.ArrayList(u8) = .empty,
    levels: std.ArrayList(Level) = .empty,

    const Level = struct { dir: Dir, path_len: usize, removed: bool = false };

    fn init(c: *Client, path: []const u8, options: TreeOptions) Allocator.Error!Tree {
        // With a `/` behind it a link is followed, by `lstat` too.
        const trimmed = std.mem.trimEnd(u8, path, "/");
        var t: Tree = .{ .client = c, .max_depth = options.max_depth };
        try t.path.appendSlice(c.gpa, if (trimmed.len == 0 and path.len != 0) "/" else trimmed);
        return t;
    }

    fn deinit(t: *Tree) void {
        while (t.levels.items.len != 0) t.leave();
        t.levels.deinit(t.client.gpa);
        t.path.deinit(t.client.gpa);
    }

    fn top(t: *Tree) ?*Level {
        return if (t.levels.items.len == 0) null else &t.levels.items[t.levels.items.len - 1];
    }

    /// Opens the directory `path`. False: it is something else, a link for one.
    fn enter(t: *Tree) TreeError!bool {
        const c = t.client;
        // What a listing says does not do: a server may look through links there.
        if ((try c.lstat(t.path.items)).kind() != .directory) return false;
        if (t.levels.items.len >= t.max_depth) return error.TooDeep;
        try t.levels.ensureUnusedCapacity(c.gpa, 1);
        t.levels.appendAssumeCapacity(.{ .dir = try c.openDir(t.path.items), .path_len = t.path.items.len });
        return true;
    }

    /// The next name in the directory that was entered last; `path` leads to it.
    fn next(t: *Tree) TreeError!?wire.Entry {
        const c = t.client;
        const level = t.top().?;
        while (true) {
            t.path.shrinkRetainingCapacity(level.path_len);
            var entry = try c.readDir(&level.dir) orelse return null;
            if (!entry.isPlain()) return error.UnsafeName;
            if (level.path_len != 0 and t.path.items[level.path_len - 1] != '/') try t.path.append(c.gpa, '/');
            try t.path.appendSlice(c.gpa, entry.name);
            if (entry.attributes.kind() == .unknown) {
                entry.attributes = c.lstat(t.path.items) catch |err| if (err == error.NoSuchFile) continue else return err;
            }
            return entry;
        }
    }

    /// Does not wait for the answer.
    fn leave(t: *Tree) void {
        const level = t.levels.pop().?;
        t.path.shrinkRetainingCapacity(level.path_len);
        t.client.gpa.free(level.dir.batch);
        t.client.closeQuietly(.{ .handle = level.dir.handle });
    }
};

/// See `Client.walk`. Other calls of the client may come between two `next`.
pub const Walker = struct {
    tree: Tree,
    begun: bool = false,
    /// What `next` gave last is a directory, and the next call goes into it.
    pending: bool = false,

    pub const Step = struct {
        /// From the `path` of `walk` on. Borrows, as the rest does, until the next `next`.
        path: []const u8,
        /// Of a link its own. Without a type if the server has not even one for `lstat`.
        attributes: Attributes,
        /// 0 is what the walk began with.
        depth: usize,
    };

    pub fn deinit(w: *Walker) void {
        w.tree.deinit();
        w.* = undefined;
    }

    /// `null` is the end. After an error of the server's, `TooDeep` and
    /// `UnsafeName` the walk may go on: the next call leaves out what it was
    /// about, a directory that cannot be opened or read (further), or a name.
    pub fn next(w: *Walker) TreeError!?Step {
        const t = &w.tree;
        if (!w.begun) {
            const attributes = try t.client.lstat(t.path.items);
            w.begun = true;
            w.pending = attributes.kind() == .directory;
            return .{ .path = t.path.items, .attributes = attributes, .depth = 0 };
        }
        if (w.pending) {
            w.pending = false;
            _ = try t.enter();
        }
        while (t.levels.items.len != 0) {
            const entry = t.next() catch |err| {
                switch (err) {
                    error.UnsafeName => {},
                    // The entry behind the one that failed is as good as any;
                    // a listing that failed is over.
                    else => if (t.path.items.len == t.top().?.path_len) t.leave(),
                }
                return err;
            } orelse {
                t.leave();
                continue;
            };
            w.pending = entry.attributes.kind() == .directory;
            return .{ .path = t.path.items, .attributes = entry.attributes, .depth = t.levels.items.len };
        }
        return null;
    }

    /// Does not go into the directory that `next` gave last.
    pub fn skip(w: *Walker) void {
        w.pending = false;
    }
};
