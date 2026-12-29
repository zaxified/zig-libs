// SPDX-License-Identifier: MIT

//! The QPACK decoder (RFC 9204): receives the peer's encoder stream and
//! field sections, and produces the decoder stream.

const std = @import("std");
const Allocator = std.mem.Allocator;
const static_table = @import("static_table.zig").table;
const huffman = @import("huffman.zig");
const wire = @import("wire.zig");
const wipe = @import("wipe.zig");
const table_mod = @import("table.zig");
const common = @import("common.zig");
const Table = table_mod.Table;
const Field = common.Field;
const HeaderList = common.HeaderList;

const entry_overhead = table_mod.entry_overhead;

/// Upper bound of `Options.max_blocked_streams`.
pub const max_blocked_streams_limit: u32 = 4096;

pub const Decoder = struct {
    gpa: Allocator,
    options: Options,
    table: Table = .{},
    /// Start of an instruction the last chunk of the encoder stream cut.
    partial: std.ArrayList(u8) = .empty,
    /// Octets `partial` must reach before it is worth parsing again.
    need: usize = 0,
    /// Huffman output of an encoder instruction.
    scratch: std.ArrayList(u8) = .empty,
    /// Buffers of `decodeBody`, empty between sections.
    field_storage: std.ArrayList(u8) = .empty,
    spans: std.ArrayList(Span) = .empty,
    /// Blocked sections, ordered by Required Insert Count (one per stream).
    blocked: std.ArrayList(Blocked) = .empty,
    blocked_bytes: usize = 0,
    /// The `SectionReader`s not yet finished, failed or freed.
    readers: std.ArrayList(Open) = .empty,
    reader_serial: u64 = 0,
    /// Section Acknowledgments and Stream Cancellations not yet taken.
    out: std.ArrayList(u8) = .empty,
    /// The Known Received Count the encoder will have once `out` is taken.
    known_received: u64 = 0,

    const Open = struct {
        serial: u64,
        stream_id: u62,
        /// The reader's Required Insert Count once its prefix said it blocks,
        /// else 0. It blocks while this is above the insert count.
        required: u64 = 0,
    };

    pub const Options = struct {
        /// Table capacity we allow the peer; clamped to 1 MiB. Advertise
        /// what `settings` returns, never this value as passed: the Required
        /// Insert Count arithmetic of both ends rests on the same number.
        max_table_capacity: usize = 4096,
        /// Streams we allow the peer to block; clamped to
        /// `max_blocked_streams_limit`, and advertised through `settings`.
        max_blocked_streams: u32 = 16,
        /// Cap of one decoded field section, name + value + 32 per field
        /// (RFC 9114 4.2.2).
        max_field_section_size: usize = 64 * 1024,
        /// Cap of the octets held for blocked sections.
        max_blocked_bytes: usize = 64 * 1024,
        /// Cap of decoder stream octets queued and not taken.
        max_decoder_stream_bytes: usize = 16 * 1024,
    };

    const Blocked = struct {
        stream_id: u62,
        required: u64,
        base: u64,
        /// The representations, prefix removed.
        body: []u8,
    };

    pub const Error = error{
        /// QPACK_DECOMPRESSION_FAILED: a connection error.
        DecompressionFailed,
        /// The decoded list exceeds `max_field_section_size`: refuse the
        /// message (the decoder stays usable; `cancelStream` the stream).
        FieldSectionTooLarge,
        /// More streams blocked than `max_blocked_streams`: RFC 9204 2.1.2
        /// makes this QPACK_DECOMPRESSION_FAILED.
        TooManyBlockedStreams,
        /// `max_blocked_bytes` would be exceeded. The section is not held:
        /// cancel the stream (`cancelStream`), or the entries it refers to
        /// stay pinned at the peer. Not a QPACK connection error.
        BlockedBytesExceeded,
        /// The stream already has a blocked section: the caller must not read
        /// the stream further until it unblocks.
        StreamBlocked,
        /// `max_decoder_stream_bytes` would be exceeded: take the decoder
        /// stream first.
        DecoderStreamBacklog,
        OutOfMemory,
    };

    pub const EncoderStreamError = error{
        /// QPACK_ENCODER_STREAM_ERROR: a connection error.
        EncoderStreamError,
        OutOfMemory,
    };

    pub const Result = union(enum) {
        /// The decoded section; free with `HeaderList.deinit`.
        fields: HeaderList,
        /// Required Insert Count not yet reached; the decoder holds the
        /// section and `nextUnblocked` returns it later.
        blocked: u64,
    };

    pub const Unblocked = struct {
        stream_id: u62,
        result: Error!HeaderList,
    };

    pub fn init(gpa: Allocator, options: Options) Decoder {
        var o = options;
        o.max_table_capacity = @min(o.max_table_capacity, table_mod.max_capacity_limit);
        o.max_blocked_streams = @min(o.max_blocked_streams, max_blocked_streams_limit);
        return .{ .gpa = gpa, .options = o };
    }

    /// What to put into SETTINGS: the options after clamping.
    pub fn settings(d: *const Decoder) common.Settings {
        return .{
            .max_table_capacity = d.options.max_table_capacity,
            .max_blocked_streams = d.options.max_blocked_streams,
        };
    }

    pub fn deinit(d: *Decoder) void {
        d.table.deinit(d.gpa);
        wipe.release(d.gpa, &d.field_storage);
        d.spans.deinit(d.gpa);
        wipe.release(d.gpa, &d.partial);
        wipe.release(d.gpa, &d.scratch);
        for (d.blocked.items) |b| wipe.free(d.gpa, b.body);
        d.blocked.deinit(d.gpa);
        d.readers.deinit(d.gpa);
        d.out.deinit(d.gpa);
        d.* = undefined;
    }

    /// Entries the peer has inserted so far.
    pub fn insertCount(d: *const Decoder) u64 {
        return d.table.insertCount();
    }

    // ── encoder stream ──────────────────────────────────────────────────

    /// Process the next octets of the peer's encoder stream, cut anywhere.
    /// After an error the decoder must not be used again.
    pub fn feedEncoderStream(d: *Decoder, bytes: []const u8) EncoderStreamError!void {
        var input = bytes;
        // Complete the instruction the last chunk cut, taking no more than it
        // is known to need.
        while (d.partial.items.len != 0) {
            const take = @min(d.need - d.partial.items.len, input.len);
            try wipe.ensureUnused(d.gpa, &d.partial, take);
            d.partial.appendSliceAssumeCapacity(input[0..take]);
            input = input[take..];
            if (d.partial.items.len < d.need) return;
            const want = d.instructionLen(d.partial.items) catch return error.EncoderStreamError;
            if (want > d.partial.items.len) {
                d.need = want;
                continue;
            }
            try d.apply(d.partial.items);
            wipe.zero(d.partial.items);
            d.partial.clearRetainingCapacity();
            // One long instruction does not stay with the connection.
            if (d.partial.capacity > retained_bytes) wipe.release(d.gpa, &d.partial);
        }
        defer if (d.scratch.capacity > retained_bytes) wipe.release(d.gpa, &d.scratch);
        while (input.len != 0) {
            const want = d.instructionLen(input) catch return error.EncoderStreamError;
            if (want > input.len) {
                d.need = want;
                try wipe.ensureUnused(d.gpa, &d.partial, input.len);
                d.partial.appendSliceAssumeCapacity(input);
                return;
            }
            try d.apply(input[0..want]);
            input = input[want..];
        }
    }

    /// Octets the instruction at the start of `buf` needs: its exact length, or
    /// a lower bound above `buf.len` while the length is not yet known. Reads
    /// only integers, so a long instruction fed one octet at a time costs
    /// nothing until it is complete. A string no table entry can hold is
    /// refused here, which bounds what `partial` collects.
    fn instructionLen(d: *const Decoder, buf: []const u8) error{Refused}!usize {
        const first = buf[0];
        if (first & 0x80 != 0) {
            const name = wire.decodeInt(buf, 6) catch |e| return more(e, buf.len);
            return d.stringEnd(buf, name.len, 7);
        }
        if (first & 0x40 != 0) {
            const name_end = try d.stringEnd(buf, 0, 5);
            if (name_end > buf.len) return name_end;
            return d.stringEnd(buf, name_end, 7);
        }
        const int = wire.decodeInt(buf, 5) catch |e| return more(e, buf.len);
        return int.len;
    }

    fn more(e: wire.IntError, len: usize) error{Refused}!usize {
        return switch (e) {
            error.Truncated => len + 1,
            error.IntegerOverflow => error.Refused,
        };
    }

    /// End of the string literal starting at `buf[at]`.
    fn stringEnd(d: *const Decoder, buf: []const u8, at: usize, prefix_bits: u4) error{Refused}!usize {
        if (at >= buf.len) return at + 1;
        const head = wire.decodeStringHead(buf[at..], prefix_bits) catch |e| return more(e, buf.len);
        // A Huffman symbol is at most 30 bits, under 4 octets.
        const limit: u64 = if (head.huffman) @as(u64, d.table.capacity) * 4 else d.table.capacity;
        if (head.len > limit) return error.Refused;
        return at + head.head_len + @as(usize, @intCast(head.len));
    }

    /// Apply one complete instruction.
    fn apply(d: *Decoder, ins: []const u8) EncoderStreamError!void {
        const first = ins[0];
        if (first & 0x80 != 0) {
            const idx = wire.decodeInt(ins, 6) catch return error.EncoderStreamError;
            const name: table_mod.Str = if (first & 0x40 != 0) blk: {
                if (idx.value >= static_table.len) return error.EncoderStreamError;
                break :blk .{ .bytes = static_table[@intCast(idx.value)].name };
            } else (d.relative(idx.value) orelse return error.EncoderStreamError).name_str;
            var pos = idx.len;
            const value = try d.string(ins, &pos, 7, 0);
            try d.insert(.{ .share = name }, .{ .copy = value });
        } else if (first & 0x40 != 0) {
            var pos: usize = 0;
            const name = try d.string(ins, &pos, 5, 0);
            const value = try d.string(ins, &pos, 7, name.len);
            try d.insert(.{ .copy = name }, .{ .copy = value });
        } else if (first & 0x20 != 0) {
            const int = wire.decodeInt(ins, 5) catch return error.EncoderStreamError;
            if (int.value > d.options.max_table_capacity) return error.EncoderStreamError;
            d.table.setCapacity(d.gpa, @intCast(int.value));
        } else {
            const int = wire.decodeInt(ins, 5) catch return error.EncoderStreamError;
            const e = d.relative(int.value) orelse return error.EncoderStreamError;
            try d.insert(.{ .share = e.name_str }, .{ .share = e.value_str });
        }
    }

    /// Encoder stream relative index: 0 is the newest entry (3.2.5).
    fn relative(d: *const Decoder, idx: u64) ?table_mod.Entry {
        const count = d.table.insertCount();
        if (idx >= count) return null;
        return d.table.get(count - 1 - idx);
    }

    /// The string at `ins[pos.*]`, decoded into `scratch` at offset `at` when
    /// Huffman coded. `scratch` is sized for name and value together first, so
    /// the slice of the name stays valid while the value is decoded.
    fn string(d: *Decoder, ins: []const u8, pos: *usize, prefix_bits: u4, at: usize) EncoderStreamError![]const u8 {
        const head = wire.decodeStringHead(ins[pos.*..], prefix_bits) catch return error.EncoderStreamError;
        const start = pos.* + head.head_len;
        const raw = ins[start..][0..@intCast(head.len)];
        pos.* = start + raw.len;
        if (!head.huffman) return raw;
        // Sized by what arrived, not by the capacity: name and value of this
        // instruction together decode to no more.
        const need = @min(d.table.capacity, huffman.maxDecodedLen(ins.len));
        if (d.scratch.capacity < need) {
            wipe.release(d.gpa, &d.scratch);
            try d.scratch.ensureTotalCapacityPrecise(d.gpa, need);
        }
        const space = d.scratch.allocatedSlice()[at..@min(d.scratch.capacity, d.table.capacity)];
        const n = huffman.decode(space, raw) catch return error.EncoderStreamError;
        return space[0..n];
    }

    fn insert(d: *Decoder, name: table_mod.Source, value: table_mod.Source) EncoderStreamError!void {
        if (name.bytes().len + value.bytes().len + entry_overhead > d.table.capacity) return error.EncoderStreamError;
        const p = try d.table.prepare(d.gpa, name, value);
        d.table.commit(d.gpa, p);
    }

    // ── field sections ──────────────────────────────────────────────────

    /// The Required Insert Count and the Base of a section (4.5.1), and the
    /// octets they took.
    const Prefix = struct { required: u64, base: u64, len: usize };

    /// `buf` is the start of a section of `avail` octets. `NeedMore`: `buf`
    /// ends inside the prefix and the section does not.
    fn sectionPrefix(d: *const Decoder, buf: []const u8, avail: u64) (Error || error{NeedMore})!Prefix {
        const ric = wire.decodeInt(buf, 8) catch |e| return cut(e, buf.len, avail);
        const required = try d.requiredInsertCount(ric.value);
        const rest = buf[ric.len..];
        const delta = wire.decodeInt(rest, 7) catch |e| return cut(e, buf.len, avail);
        const base = if (rest[0] & 0x80 == 0)
            std.math.add(u64, required, delta.value) catch return error.DecompressionFailed
        else blk: {
            if (required <= delta.value) return error.DecompressionFailed;
            break :blk required - delta.value - 1;
        };
        return .{ .required = required, .base = base, .len = ric.len + delta.len };
    }

    fn cut(e: wire.IntError, len: usize, avail: u64) error{ NeedMore, DecompressionFailed } {
        return if (e == error.Truncated and len < avail) error.NeedMore else error.DecompressionFailed;
    }

    /// Decode one complete encoded field section of `stream_id`.
    pub fn decodeSection(d: *Decoder, stream_id: u62, section: []const u8) Error!Result {
        for (d.blocked.items) |b| if (b.stream_id == stream_id) return error.StreamBlocked;
        const pre = d.sectionPrefix(section, section.len) catch |e| switch (e) {
            error.NeedMore => unreachable, // the whole section is here
            else => |other| return other,
        };
        const body = section[pre.len..];
        if (pre.required <= d.table.insertCount())
            return .{ .fields = try d.decodeBody(stream_id, pre.required, pre.base, body) };

        if (d.blockedCount() >= d.options.max_blocked_streams) return error.TooManyBlockedStreams;
        if (body.len > d.options.max_blocked_bytes - d.blocked_bytes) return error.BlockedBytesExceeded;
        try d.block(stream_id, pre.required, pre.base, body);
        d.blocked_bytes += body.len;
        return .{ .blocked = pre.required };
    }

    /// Hold a copy of a blocked section's representations; the caller counts
    /// them in `blocked_bytes`.
    fn block(d: *Decoder, stream_id: u62, required: u64, base: u64, body: []const u8) Allocator.Error!void {
        try d.blocked.ensureUnusedCapacity(d.gpa, 1);
        const copy = try d.gpa.dupe(u8, body);
        var at = d.blocked.items.len;
        while (at > 0 and d.blocked.items[at - 1].required > required) at -= 1;
        d.blocked.insertAssumeCapacity(at, .{ .stream_id = stream_id, .required = required, .base = base, .body = copy });
    }

    // ── a section as its octets arrive ──────────────────────────────────

    /// Decode the section of `stream_id` as its octets arrive. `len` is the
    /// section's length, known from the HEADERS or PUSH_PROMISE frame. The
    /// result, the errors and the limits are those of `decodeSection` over the
    /// whole section at the time the last octet is fed; an error may surface
    /// before that, and one that a whole decode finds before another may not
    /// be the first found (see the module's SPEC.md). Field lines are decoded
    /// as they complete; only the line in progress is held, and nothing is
    /// sized from a declared length. A blocked section is held and counted in
    /// `max_blocked_bytes`. The reader points at the decoder, which must not
    /// move or be deinitialised first; free it with `deinit`.
    ///
    /// A stream has one reader at a time (`StreamBlocked` otherwise). A reader
    /// that blocks counts against `max_blocked_streams` until its entries are
    /// there or it ends. `cancelStream` cancels it: `feed` and `finish` then
    /// return `StreamCancelled`, and only `deinit` is left.
    pub fn sectionReader(d: *Decoder, stream_id: u62, len: u64) error{ StreamBlocked, OutOfMemory }!SectionReader {
        for (d.blocked.items) |b| if (b.stream_id == stream_id) return error.StreamBlocked;
        for (d.readers.items) |o| if (o.stream_id == stream_id) return error.StreamBlocked;
        try d.readers.append(d.gpa, .{ .serial = d.reader_serial, .stream_id = stream_id });
        defer d.reader_serial += 1;
        return .{
            .serial = d.reader_serial,
            .s = .{ .d = d, .body = &.{}, .required = 0, .base = 0 },
            .stream_id = stream_id,
            .len = len,
            .left = len,
        };
    }

    /// What a `SectionReader` returns.
    pub const ReadError = Error || error{
        /// The stream was cancelled (`cancelStream`) under the reader.
        StreamCancelled,
    };

    pub const SectionReader = struct {
        serial: u64,
        /// The decoded fields so far.
        s: Section,
        stream_id: u62,
        /// Octets of the section.
        len: u64,
        /// Octets not yet fed.
        left: u64,
        /// Octets of whole units (the prefix, field lines) behind us.
        parsed: u64 = 0,
        /// The start of a unit that a chunk cut.
        partial: std.ArrayList(u8) = .empty,
        /// Octets `partial` must reach before it is worth parsing again.
        need: usize = 0,
        /// The representations of a blocked section, counted in
        /// `Decoder.blocked_bytes`.
        held: std.ArrayList(u8) = .empty,
        state: union(enum) { prefix, fields, blocked, failed: ReadError, finished } = .prefix,

        pub fn deinit(r: *SectionReader) void {
            r.drop();
            r.* = undefined;
        }

        /// Whether every octet of the section has been fed.
        pub fn done(r: *const SectionReader) bool {
            return r.left == 0;
        }

        /// Take the next octets of the section and return how many of `bytes`
        /// belong to it. After an error every call returns it again: cancel
        /// the stream (or, for a QPACK error, close the connection).
        pub fn feed(r: *SectionReader, bytes: []const u8) ReadError!usize {
            switch (r.state) {
                .failed => |e| return e,
                .finished => return 0,
                else => {},
            }
            if (r.open() == null) return r.fail(error.StreamCancelled);
            const n: usize = @intCast(@min(bytes.len, r.left));
            r.left -= n;
            r.take(bytes[0..n]) catch |e| return r.fail(e);
            return n;
        }

        /// The decoder's record of this reader; null once cancelled or ended.
        fn open(r: *const SectionReader) ?usize {
            for (r.s.d.readers.items, 0..) |o, i| if (o.serial == r.serial) return i;
            return null;
        }

        fn fail(r: *SectionReader, e: ReadError) ReadError {
            r.drop();
            r.state = .{ .failed = e };
            return e;
        }

        /// Free and wipe everything held, and give the reader's place back.
        fn drop(r: *SectionReader) void {
            if (r.open()) |i| _ = r.s.d.readers.swapRemove(i);
            const gpa = r.s.d.gpa;
            r.s.d.blocked_bytes -= r.held.items.len;
            wipe.release(gpa, &r.held);
            wipe.release(gpa, &r.partial);
            wipe.release(gpa, &r.s.storage);
            r.s.spans.clearAndFree(gpa);
        }

        fn take(r: *SectionReader, chunk: []const u8) Error!void {
            const d = r.s.d;
            if (r.state == .blocked and r.s.required <= d.table.insertCount()) {
                // The entries have come: read what was held, and hold no more.
                r.state = .fields;
                var held = r.held;
                r.held = .empty;
                d.blocked_bytes -= held.items.len;
                defer wipe.release(d.gpa, &held);
                try r.parse(held.items);
            }
            return r.parse(chunk);
        }

        fn parse(r: *SectionReader, chunk: []const u8) Error!void {
            const gpa = r.s.d.gpa;
            var input = chunk;
            while (true) {
                if (r.state == .blocked) {
                    try r.hold(r.partial.items);
                    wipe.zero(r.partial.items);
                    r.partial.clearRetainingCapacity();
                    return r.hold(input);
                }
                var buf = input;
                if (r.partial.items.len != 0) {
                    const add = @min(r.need - r.partial.items.len, input.len);
                    try wipe.ensureUnused(gpa, &r.partial, add);
                    r.partial.appendSliceAssumeCapacity(input[0..add]);
                    input = input[add..];
                    if (r.partial.items.len < r.need) return;
                    buf = r.partial.items;
                } else if (input.len == 0) return;
                const used = r.unit(buf) catch |e| switch (e) {
                    error.NeedMore => {
                        r.need = r.s.need;
                        if (r.partial.items.len == 0) {
                            try wipe.ensureUnused(gpa, &r.partial, input.len);
                            r.partial.appendSliceAssumeCapacity(input);
                            return;
                        }
                        continue;
                    },
                    else => |other| return other,
                };
                r.parsed += used;
                if (r.partial.items.len == 0) {
                    input = input[used..];
                } else {
                    // What `partial` collected ends with the unit, unless the
                    // unit is the prefix of a section that has just blocked.
                    const rest = r.partial.items.len - used;
                    std.mem.copyForwards(u8, r.partial.items[0..rest], r.partial.items[used..]);
                    wipe.zero(r.partial.items[rest..]);
                    r.partial.items.len = rest;
                }
            }
        }

        /// The prefix or one field line at the start of `buf`; its length.
        fn unit(r: *SectionReader, buf: []const u8) (Error || error{NeedMore})!usize {
            const s = &r.s;
            const avail = r.len - r.parsed;
            if (r.state == .prefix) {
                const pre = s.d.sectionPrefix(buf, avail) catch |e| {
                    if (e == error.NeedMore) s.need = buf.len + 1;
                    return e;
                };
                s.required = pre.required;
                s.base = pre.base;
                if (pre.required <= s.d.table.insertCount()) {
                    r.state = .fields;
                } else {
                    if (s.d.blockedCount() >= s.d.options.max_blocked_streams) return error.TooManyBlockedStreams;
                    r.state = .blocked;
                    s.d.readers.items[r.open().?].required = pre.required;
                }
                return pre.len;
            }
            s.body = buf;
            s.pos = 0;
            s.avail = avail;
            const mark = s.storage.items.len;
            s.step() catch |e| {
                if (e == error.NeedMore) {
                    wipe.zero(s.storage.items[mark..]);
                    s.storage.items.len = mark;
                }
                return e;
            };
            return s.pos;
        }

        /// Keep octets of a blocked section, within `max_blocked_bytes`.
        fn hold(r: *SectionReader, bytes: []const u8) Error!void {
            const d = r.s.d;
            if (bytes.len > d.options.max_blocked_bytes - d.blocked_bytes) return error.BlockedBytesExceeded;
            try wipe.ensureUnused(d.gpa, &r.held, bytes.len);
            r.held.appendSliceAssumeCapacity(bytes);
            d.blocked_bytes += bytes.len;
        }

        /// The section, once all of it was fed (`done`), as `decodeSection`
        /// would return it now: the fields, or
        /// `blocked`, after which the decoder holds it and `nextUnblocked`
        /// returns it, and the reader is only to be freed. A section that is
        /// not all there is `DecompressionFailed`. A reader gives one result:
        /// a second call after it is `StreamCancelled`.
        ///
        /// On `DecoderStreamBacklog` or `OutOfMemory` the reader keeps the
        /// section: take the decoder stream (or free memory) and call again.
        pub fn finish(r: *SectionReader) ReadError!Result {
            const d = r.s.d;
            switch (r.state) {
                .failed => |e| return e,
                .finished => return error.StreamCancelled,
                else => {},
            }
            if (r.open() == null) return r.fail(error.StreamCancelled);
            if (r.state == .prefix) return r.fail(error.DecompressionFailed);
            if (r.left != 0) return r.fail(error.DecompressionFailed);
            for (d.blocked.items) |b| if (b.stream_id == r.stream_id) return r.fail(error.StreamBlocked);
            const required = r.s.required;
            const fields: HeaderList = if (r.state == .fields) blk: {
                if (required != 0 and d.out.items.len + wire.max_int_len > d.options.max_decoder_stream_bytes)
                    return error.DecoderStreamBacklog;
                break :blk try d.emit(r.stream_id, required, &r.s);
            } else if (required <= d.table.insertCount())
                d.decodeBody(r.stream_id, required, r.s.base, r.held.items) catch |e| switch (e) {
                    error.DecoderStreamBacklog, error.OutOfMemory => return e,
                    else => return r.fail(e),
                }
            else {
                // The reader's own place becomes the section's.
                if (d.blockedCount() > d.options.max_blocked_streams) return r.fail(error.TooManyBlockedStreams);
                try d.block(r.stream_id, required, r.s.base, r.held.items);
                // The octets stay counted: they are the decoder's now.
                wipe.release(d.gpa, &r.held);
                r.drop();
                r.state = .finished;
                return .{ .blocked = required };
            };
            r.drop();
            r.state = .finished;
            return .{ .fields = fields };
        }
    };

    /// The next blocked section whose entries have arrived, or null. Call
    /// after `feedEncoderStream`, until it returns null.
    ///
    /// On `DecoderStreamBacklog` or `OutOfMemory` the section is kept: take
    /// the decoder stream (or free memory) and call again. Any error in
    /// `result` drops it: `FieldSectionTooLarge` means cancel the stream
    /// (`cancelStream`), `DecompressionFailed` closes the connection.
    pub fn nextUnblocked(d: *Decoder) error{ DecoderStreamBacklog, OutOfMemory }!?Unblocked {
        if (d.blocked.items.len == 0 or d.blocked.items[0].required > d.table.insertCount()) return null;
        const b = d.blocked.items[0];
        const result = d.decodeBody(b.stream_id, b.required, b.base, b.body);
        // An error of the function, not of the section: a loop that skips a
        // failed section cannot spin on one that stays.
        if (result) |_| {} else |err| switch (err) {
            error.DecoderStreamBacklog => return error.DecoderStreamBacklog,
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        }
        _ = d.blocked.orderedRemove(0);
        d.blocked_bytes -= b.body.len;
        wipe.free(d.gpa, b.body);
        return .{ .stream_id = b.stream_id, .result = result };
    }

    /// Streams currently blocked: held sections and open readers that wait.
    pub fn blockedCount(d: *const Decoder) usize {
        var n = d.blocked.items.len;
        const count = d.table.insertCount();
        for (d.readers.items) |o| n += @intFromBool(o.required > count);
        return n;
    }

    /// The stream was reset or is no longer read (2.2.2.2): drops its blocked
    /// section, cancels its `SectionReader` and queues a Stream Cancellation.
    /// On an error the section is gone and the instruction is not queued: call
    /// again once there is room.
    pub fn cancelStream(d: *Decoder, stream_id: u62) error{ DecoderStreamBacklog, OutOfMemory }!void {
        for (d.readers.items, 0..) |o, i| if (o.stream_id == stream_id) {
            _ = d.readers.swapRemove(i);
            break;
        };
        for (d.blocked.items, 0..) |b, i| if (b.stream_id == stream_id) {
            d.blocked_bytes -= b.body.len;
            wipe.free(d.gpa, b.body);
            _ = d.blocked.orderedRemove(i);
            break;
        };
        // With a zero capacity the encoder holds no references (4.4.2).
        if (d.options.max_table_capacity != 0) try d.queue(0x40, 6, stream_id);
    }

    /// Append the pending decoder stream instructions to `out` (grown with the
    /// decoder's allocator), ending with an Insert Count Increment for the
    /// entries no acknowledgment has covered.
    pub fn writeDecoderStream(d: *Decoder, out: *std.ArrayList(u8)) Allocator.Error!void {
        try out.ensureUnusedCapacity(d.gpa, d.out.items.len + wire.max_int_len);
        out.appendSliceAssumeCapacity(d.out.items);
        d.out.clearRetainingCapacity();
        const count = d.table.insertCount();
        if (count > d.known_received) {
            var tmp: [wire.max_int_len]u8 = undefined;
            const n = wire.encodeInt(&tmp, 0x00, 6, count - d.known_received);
            out.appendSliceAssumeCapacity(tmp[0..n]);
            d.known_received = count;
        }
    }

    fn queue(d: *Decoder, flags: u8, prefix_bits: u4, value: u64) error{ DecoderStreamBacklog, OutOfMemory }!void {
        var tmp: [wire.max_int_len]u8 = undefined;
        const n = wire.encodeInt(&tmp, flags, prefix_bits, value);
        if (n > d.options.max_decoder_stream_bytes -| d.out.items.len) return error.DecoderStreamBacklog;
        try d.out.appendSlice(d.gpa, tmp[0..n]);
    }

    /// RFC 9204 4.5.1.1.
    fn requiredInsertCount(d: *const Decoder, encoded: u64) Error!u64 {
        if (encoded == 0) return 0;
        const max_entries: u64 = d.options.max_table_capacity / entry_overhead;
        const full_range = 2 * max_entries;
        if (encoded > full_range) return error.DecompressionFailed;
        const max_value = d.table.insertCount() + max_entries;
        const max_wrapped = max_value / full_range * full_range;
        var required = max_wrapped + encoded - 1;
        if (required > max_value) {
            if (required <= full_range) return error.DecompressionFailed;
            required -= full_range;
        }
        if (required == 0) return error.DecompressionFailed;
        return required;
    }

    /// Offsets into the string storage, which may move while it grows.
    const Span = struct {
        name_off: usize,
        name_len: usize,
        value_off: usize,
        value_len: usize,
        sensitive: bool,
    };

    const Section = struct {
        d: *Decoder,
        /// The section, or as much of it as is there.
        body: []const u8,
        pos: usize = 0,
        /// Octets the section has from `body[0]` on: `body.len` when all of
        /// it is there.
        avail: u64 = 0,
        /// Octets `body` must reach, after `NeedMore`.
        need: usize = 0,
        required: u64,
        base: u64,
        storage: std.ArrayList(u8) = .empty,
        spans: std.ArrayList(Span) = .empty,
        size: usize = 0,

        const StepError = Error || error{NeedMore};

        /// `NeedMore` unless `body` holds `n` octets past `pos`.
        fn want(s: *Section, n: usize) error{NeedMore}!void {
            if (s.body.len - s.pos >= n) return;
            s.need = s.pos + n;
            return error.NeedMore;
        }

        fn int(s: *Section, prefix_bits: u4) StepError!u64 {
            const v = wire.decodeInt(s.body[s.pos..], prefix_bits) catch |e| {
                if (e == error.Truncated) s.need = s.body.len + 1;
                return cut(e, s.body.len, s.avail);
            };
            s.pos += v.len;
            return v.value;
        }

        /// Entry at absolute index `abs`, which must lie below the Required
        /// Insert Count and not be evicted (2.2.3).
        fn entry(s: *const Section, abs: u64) Error!table_mod.Entry {
            if (abs >= s.required) return error.DecompressionFailed;
            return s.d.table.get(abs) orelse error.DecompressionFailed;
        }

        fn relativeAbs(s: *const Section, idx: u64) Error!u64 {
            if (idx >= s.base) return error.DecompressionFailed;
            return s.base - 1 - idx;
        }

        fn staticEntry(idx: u64) Error!@TypeOf(static_table[0]) {
            if (idx >= static_table.len) return error.DecompressionFailed;
            return static_table[@intCast(idx)];
        }

        /// Room left for name and value of one more field.
        fn room(s: *const Section) Error!usize {
            const left = s.d.options.max_field_section_size - s.size;
            if (left < entry_overhead) return error.FieldSectionTooLarge;
            return left - entry_overhead;
        }

        fn copy(s: *Section, bytes: []const u8) Error!void {
            try s.reserve(bytes.len);
            s.storage.appendSliceAssumeCapacity(bytes);
        }

        /// Room for `n` more octets of strings. The storage does not grow past what the decoder keeps while
        /// that is enough: a block one step larger would be freed after the section, and taken again for the next.
        ///
        /// Inline, with the test for room here: nearly every string of a section finds room, ten of them in an
        /// ordinary request, and a call for each cost 300 instructions a request (measured, 2026-12-30).
        inline fn reserve(s: *Section, n: usize) Error!void {
            if (s.storage.capacity - s.storage.items.len >= n) return;
            try wipe.ensureUnusedKeeping(s.d.gpa, &s.storage, n, retained_bytes);
        }

        /// Decode a string literal onto `storage`, at most `limit` octets.
        fn literal(s: *Section, prefix_bits: u4, limit: usize) StepError!usize {
            const head = wire.decodeStringHead(s.body[s.pos..], prefix_bits) catch |e| {
                if (e == error.Truncated) s.need = s.body.len + 1;
                return cut(e, s.body.len, s.avail);
            };
            s.pos += head.head_len;
            if (head.len > s.avail - s.pos) return error.DecompressionFailed;
            if (!head.huffman) {
                if (head.len > limit) return error.FieldSectionTooLarge;
                const len: usize = @intCast(head.len);
                try s.want(len);
                try s.copy(s.body[s.pos..][0..len]);
                s.pos += len;
                return len;
            }
            // A symbol is at most 30 bits: this many coded octets decode to
            // more than `limit`, so no more of a longer string is needed.
            const enough: usize = @intCast(@min(head.len, @as(u64, limit) *| 4 +| 8));
            try s.want(enough);
            const raw = s.body[s.pos..][0..enough];
            s.pos += enough;
            const space = @min(huffman.maxDecodedLen(raw.len), limit);
            try s.reserve(space);
            const n = huffman.decode(s.storage.unusedCapacitySlice()[0..space], raw) catch |e| switch (e) {
                error.InvalidHuffman => return error.DecompressionFailed,
                error.NoSpaceLeft => return error.FieldSectionTooLarge,
            };
            if (enough < head.len) return error.FieldSectionTooLarge;
            s.storage.items.len += n;
            return n;
        }

        fn add(s: *Section, name_off: usize, name_len: usize, value_len: usize, sensitive: bool) Error!void {
            s.size += name_len + value_len + entry_overhead;
            try s.spans.append(s.d.gpa, .{
                .name_off = name_off,
                .name_len = name_len,
                .value_off = name_off + name_len,
                .value_len = value_len,
                .sensitive = sensitive,
            });
        }

        /// A field whose name and value both come from a table.
        fn indexed(s: *Section, name: []const u8, value: []const u8) Error!void {
            if (name.len + value.len > try s.room()) return error.FieldSectionTooLarge;
            const off = s.storage.items.len;
            try s.copy(name);
            try s.copy(value);
            try s.add(off, name.len, value.len, false);
        }

        /// A literal value after a referenced name.
        fn named(s: *Section, name: []const u8, sensitive: bool) StepError!void {
            const limit = try s.room();
            if (name.len > limit) return error.FieldSectionTooLarge;
            const off = s.storage.items.len;
            try s.copy(name);
            const len = try s.literal(7, limit - name.len);
            try s.add(off, name.len, len, sensitive);
        }

        /// Every field line of a section that is all here.
        fn run(s: *Section) Error!void {
            while (s.pos < s.body.len) s.step() catch |e| switch (e) {
                error.NeedMore => unreachable, // `avail` is `body.len`
                else => |other| return other,
            };
        }

        /// One field line at `pos`. On `NeedMore` nothing was added to
        /// `spans` or `size`; `storage` may have grown.
        fn step(s: *Section) StepError!void {
            const first = s.body[s.pos];
            if (first & 0x80 != 0) { // 1 T index(6+)
                const idx = try s.int(6);
                if (first & 0x40 != 0) {
                    const e = try staticEntry(idx);
                    try s.indexed(e.name, e.value);
                } else {
                    const e = try s.entry(try s.relativeAbs(idx));
                    try s.indexed(e.name(), e.value());
                }
            } else if (first & 0x40 != 0) { // 01 N T index(4+), value
                const idx = try s.int(4);
                const name = if (first & 0x10 != 0)
                    (try staticEntry(idx)).name
                else
                    (try s.entry(try s.relativeAbs(idx))).name();
                try s.named(name, first & 0x20 != 0);
            } else if (first & 0x20 != 0) { // 001 N H len(3+), name, value
                const limit = try s.room();
                const off = s.storage.items.len;
                const name_len = try s.literal(3, limit);
                const value_len = try s.literal(7, limit - name_len);
                try s.add(off, name_len, value_len, first & 0x10 != 0);
            } else if (first & 0x10 != 0) { // 0001 index(4+)
                const idx = try s.int(4);
                const e = try s.entry(std.math.add(u64, s.base, idx) catch return error.DecompressionFailed);
                try s.indexed(e.name(), e.value());
            } else { // 0000 N index(3+), value
                const idx = try s.int(3);
                const e = try s.entry(std.math.add(u64, s.base, idx) catch return error.DecompressionFailed);
                try s.named(e.name(), first & 0x08 != 0);
            }
        }
    };

    /// Working buffers kept between sections are at most this large, so that
    /// one big section does not stay with an idle connection.
    const retained_bytes = 4096;
    const retained_spans = 128;
    /// The least the string storage begins with.
    const first_bytes = 256;

    /// Wipe what a section decoded and keep its buffers for the next one.
    fn giveBack(d: *Decoder, s: *Section) void {
        wipe.zero(s.storage.items);
        if (s.storage.capacity > retained_bytes) wipe.release(d.gpa, &s.storage) else s.storage.clearRetainingCapacity();
        if (s.spans.capacity > retained_spans) s.spans.clearAndFree(d.gpa) else s.spans.clearRetainingCapacity();
        std.mem.swap(std.ArrayList(u8), &s.storage, &d.field_storage);
        std.mem.swap(std.ArrayList(Span), &s.spans, &d.spans);
    }

    fn decodeBody(d: *Decoder, stream_id: u62, required: u64, base: u64, body: []const u8) Error!HeaderList {
        // Refuse before the work: the acknowledgment must have room.
        if (required != 0 and d.out.items.len + wire.max_int_len > d.options.max_decoder_stream_bytes)
            return error.DecoderStreamBacklog;
        var s: Section = .{ .d = d, .body = body, .avail = body.len, .required = required, .base = base };
        // The working buffers are the decoder's, lent to this section.
        std.mem.swap(std.ArrayList(u8), &s.storage, &d.field_storage);
        std.mem.swap(std.ArrayList(Span), &s.spans, &d.spans);
        defer d.giveBack(&s);
        // A decoder with nothing kept (a new one, as an embedder without a dynamic table makes for each section) would
        // grow both step by step, three and two allocations for an ordinary request. One each, by the size of the section.
        if (s.storage.capacity == 0) try s.reserve(@min(retained_bytes, @max(first_bytes, body.len *| 4)));
        if (s.spans.capacity == 0) try s.spans.ensureTotalCapacityPrecise(d.gpa, @min(retained_spans, body.len / 8 + 8));
        try s.run();
        return d.emit(stream_id, required, &s);
    }

    /// The list of what `s` decoded, and the Section Acknowledgment.
    fn emit(d: *Decoder, stream_id: u62, required: u64, s: *const Section) Error!HeaderList {
        const fields = try d.gpa.alloc(Field, s.spans.items.len);
        errdefer d.gpa.free(fields);
        const buf = try d.gpa.dupe(u8, s.storage.items);
        errdefer wipe.free(d.gpa, buf);
        for (s.spans.items, fields) |sp, *f| f.* = .{
            .name = buf[sp.name_off..][0..sp.name_len],
            .value = buf[sp.value_off..][0..sp.value_len],
            .sensitive = sp.sensitive,
        };
        if (required != 0) {
            try d.queue(0x80, 7, stream_id);
            d.known_received = @max(d.known_received, required);
        }
        return .{ .fields = fields, .storage = buf };
    }
};
