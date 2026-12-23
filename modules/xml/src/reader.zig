// SPDX-License-Identifier: MIT
//! A pull reader: one event after another from a `std.Io.Reader`, in memory
//! bounded by the options, for documents too large for `parse`'s tree.
//!
//! It accepts and refuses what `parse` with `Options.utf8_only` does (names,
//! attributes, references, the namespace rules and the XML declaration go
//! through the tree parser's own code), with two exceptions: duplicate IDs
//! are not reported, which would need memory for every ID of the document,
//! and there is no limit on the number of elements, of which nothing is kept.
//!
//! Events come BEFORE the document is known to be well-formed: a mismatched
//! tag at the end is reported at the end. Act on them provisionally until
//! `.end_of_document`. For that reason, and because duplicate IDs pass, the
//! reader is not for signature verification; use `parse` there.
//!
//! Memory: one window over the input (`Options.buffer_size`, grown for a
//! longer tag up to `max_tag_len`), one piece of character data that needed
//! rewriting (`max_piece`), and the names and namespace bindings of the open
//! elements (`max_depth`, `max_open_bytes`).

const std = @import("std");
const root = @import("root.zig");
const keyedhash = @import("keyedhash");
const internal = root.internal;
const TagParser = internal.TagParser;
const isWs = internal.whitespace;

const tree_defaults: root.Options = .{};

pub const Options = struct {
    /// Maximum element nesting depth (root = depth 1).
    max_depth: usize = tree_defaults.max_depth,
    /// Maximum number of attributes on a single element, namespace
    /// declarations included.
    max_attributes: usize = tree_defaults.max_attributes,
    /// Maximum length in bytes of any single Name (element/attribute/PI target).
    max_name_len: usize = tree_defaults.max_name_len,
    /// Maximum length in bytes of an attribute value, references expanded.
    max_attribute_value: usize = 1 << 20,
    /// Maximum length in bytes of one start or end tag, or of the XML
    /// declaration, as written in the document. A tag is held whole.
    max_tag_len: usize = 8 << 20,
    /// Maximum memory for the names and namespace declarations of all open
    /// elements together: their bytes plus a small record per declaration.
    max_open_bytes: usize = 16 << 20,
    /// Longest `Piece.bytes` handed out; at least 4 is used. Not a limit on
    /// the document: longer character data comes in several pieces.
    max_piece: usize = 1 << 18,
    /// Size of the window over the input; at least 16 is used.
    buffer_size: usize = 1 << 16,
    doctype: Doctype = .reject,
};

pub const Doctype = enum {
    /// Any `<!DOCTYPE ...>` is `DoctypeForbidden`.
    reject,
    /// Skipped, internal subset included, without interpreting it: a
    /// reference to an entity it declares is `UndefinedEntity`.
    ignore,
};

/// `DuplicateId`, `TooManyElements` and the errors about declared entities
/// are in `ParseError` but never returned by the reader.
pub const Error = root.ParseError || error{
    /// The input failed; its own reader has the details.
    ReadFailed,
    /// An attribute value longer than `Options.max_attribute_value`.
    AttributeValueTooLong,
    /// A tag or an XML declaration longer than `Options.max_tag_len`.
    TagTooLong,
    /// The open elements need more than `Options.max_open_bytes`.
    OpenElementsTooLarge,
};

/// A resolved name. `uri` is "" for "no namespace". Valid until the next call
/// of `Reader.next` or `Reader.skipElement`.
pub const Name = struct {
    prefix: []const u8,
    local: []const u8,
    uri: []const u8,

    /// Is this the name `local` in the namespace `uri`, whatever its prefix?
    pub fn is(self: Name, uri: []const u8, local: []const u8) bool {
        return std.mem.eql(u8, self.local, local) and std.mem.eql(u8, self.uri, uri);
    }
};

/// A start tag. Everything in it is valid until the next call of
/// `Reader.next` or `Reader.skipElement`.
pub const ElementStart = struct {
    name: Name,
    /// In document order, namespace declarations excluded. `span` counts
    /// input bytes from the start of the document (modulo 2^32 on a 32-bit
    /// target).
    attributes: []const root.Attribute,
    /// The namespace declarations made on this element.
    ns_decls: []const root.NsDecl,

    /// Value of the attribute with this namespace URI ("" = unprefixed) and
    /// local name, or null.
    pub fn attr(self: ElementStart, uri: []const u8, local: []const u8) ?[]const u8 {
        for (self.attributes) |a| {
            if (std.mem.eql(u8, a.local, local) and std.mem.eql(u8, a.uri, uri)) return a.value;
        }
        return null;
    }
};

/// Character data: the whole run between two pieces of markup, or a part of
/// one longer than `Options.max_piece`. References are expanded and line ends
/// normalized. The cut is a function of the document and `max_piece` alone,
/// never of how the input arrives; a run of up to `max_piece` bytes is always
/// one piece, and a cut never splits a character.
pub const Piece = struct {
    /// Valid until the next call of `Reader.next` or `Reader.skipElement`.
    bytes: []const u8,
    /// The run ends here. False: the next event continues it.
    last: bool,
};

/// A processing instruction; long data comes in pieces, like `Piece`, each
/// with the target. Slices are valid until the next call of `Reader.next` or
/// `Reader.skipElement`.
pub const Pi = struct {
    target: []const u8,
    data: []const u8,
    last: bool,
};

/// The XML declaration. Slices are valid until the next call of `Reader.next`
/// or `Reader.skipElement`.
pub const Declaration = struct {
    version: []const u8,
    /// "" when not given.
    encoding: []const u8,
    standalone: ?bool,
};

pub const Event = union(enum) {
    /// Comes first, and only if the document has one.
    declaration: Declaration,
    element_start: ElementStart,
    /// For every `element_start`, `<a/>` included.
    element_end: Name,
    text: Piece,
    cdata: Piece,
    comment: Piece,
    pi: Pi,
    /// The document was well-formed to the end of the input.
    end_of_document,
};

const Run = enum { text, cdata, comment, pi };

/// A range of `Reader.open`.
const Range = struct { at: usize, len: usize };

/// A namespace binding of an open element.
const Binding = struct {
    prefix: Range,
    uri: Range,
    hash: u32,
    /// The binding made before this one in the same bucket.
    next: ?usize,
};

const Frame = struct {
    /// The raw name (`prefix:local`) is `open[at..][0..len]`; everything from
    /// `at` on belongs to this element or a descendant.
    at: usize,
    len: usize,
    prefix_len: usize,
    /// In `open`; null for a namespace no declaration made: "" or `xml_ns`.
    uri: ?Range,
    /// Number of bindings in force outside this element.
    outer_bindings: usize,
};

pub const Reader = struct {
    gpa: std.mem.Allocator,
    input: *std.Io.Reader,
    options: Options,

    /// The window: input bytes `buf[pos..end]` are not consumed yet.
    buf: []u8 = &.{},
    /// Reading may move the window: never `self.pos += f(try self.byteAt(…))`,
    /// which adds to the old value.
    pos: usize = 0,
    end: usize = 0,
    eof: bool = false,
    /// Input bytes dropped from the front of the window.
    dropped: u64 = 0,

    failed: ?Error = null,
    started: bool = false,
    doctype_seen: bool = false,
    root_seen: bool = false,
    /// The start tag just reported was `<a/>`.
    empty_element: bool = false,
    /// Character data the last piece did not finish.
    run: ?Run = null,
    /// A character reference that did not fit into the last piece.
    carry: [4]u8 = undefined,
    carry_len: usize = 0,

    /// A piece that is not a plain slice of the window.
    piece: std.ArrayList(u8) = .empty,
    pi_target: std.ArrayList(u8) = .empty,
    /// The attributes of the last start tag.
    raw_attrs: std.ArrayList(TagParser.RawAttr) = .empty,
    ns_decls: std.ArrayList(root.NsDecl) = .empty,
    attributes: std.ArrayList(root.Attribute) = .empty,
    /// What else the parser allocates for it: values that needed rewriting.
    tag_arena: std.heap.ArenaAllocator,
    tag_parser: TagParser,

    frames: std.ArrayList(Frame) = .empty,
    /// Names and namespace bindings of the open elements, innermost last.
    open: std.ArrayList(u8) = .empty,
    bindings: std.ArrayList(Binding) = .empty,
    /// Hash buckets over `bindings`, a power of two of them or none: the
    /// latest binding of each. A binding is
    /// always removed before the ones it was made after, so removing one is
    /// restoring its `next`, and the first match in a chain is the innermost
    /// declaration of its prefix.
    buckets: []?usize = &.{},

    /// Reads nothing and allocates nothing yet. `input` must outlive the
    /// reader; it is read to its end, past the document element.
    pub fn init(gpa: std.mem.Allocator, input: *std.Io.Reader, options: Options) Reader {
        return .{
            .gpa = gpa,
            .input = input,
            .options = options,
            .tag_arena = .init(gpa),
            .tag_parser = .{
                .src = "",
                .i = 0,
                .a = undefined, // set for each tag: the arena moves with `self`
                .opts = .{ .max_attributes = options.max_attributes, .max_name_len = options.max_name_len },
                // The prefixes of the stream are the sender's choice.
                .key = .fromAddress(@intFromPtr(input)),
                .ids = .empty,
                .borrow_values = true,
            },
        };
    }

    pub fn deinit(self: *Reader) void {
        self.gpa.free(self.buf);
        self.gpa.free(self.buckets);
        self.piece.deinit(self.gpa);
        self.pi_target.deinit(self.gpa);
        self.raw_attrs.deinit(self.gpa);
        self.ns_decls.deinit(self.gpa);
        self.attributes.deinit(self.gpa);
        self.tag_arena.deinit();
        self.frames.deinit(self.gpa);
        self.open.deinit(self.gpa);
        self.bindings.deinit(self.gpa);
        self.* = undefined;
    }

    /// The next event. Its slices are valid until the next call of `next` or
    /// `skipElement`. After an error every further call returns that error;
    /// after `.end_of_document`, `.end_of_document`.
    pub fn next(self: *Reader) Error!Event {
        if (self.failed) |e| return e;
        return self.advance() catch |e| {
            self.failed = e;
            return e;
        };
    }

    /// Read to the end of the innermost open element, its `element_end`
    /// included. Right after an `element_start` that skips the whole element,
    /// `<a/>` too. The skipped part is checked like the rest. With no element
    /// open it does nothing.
    pub fn skipElement(self: *Reader) Error!void {
        const outer = std.math.sub(usize, self.frames.items.len, 1) catch return;
        while (self.frames.items.len > outer) _ = try self.next();
    }

    /// Number of open elements: after an `element_start` that element counts,
    /// after its `element_end` it does not.
    pub fn depth(self: *const Reader) usize {
        return self.frames.items.len;
    }

    /// The namespace a prefix is bound to where the reader stands, as
    /// `Element.resolveNs` answers it: "" for the default prefix ("") when
    /// there is no default namespace, null for an undeclared prefix. For QNames
    /// in values (`xsi:type="p:t"`). Valid until the next call of `next` or
    /// `skipElement`.
    pub fn resolveNs(self: *const Reader, prefix: []const u8) ?[]const u8 {
        if (std.mem.eql(u8, prefix, "xml")) return root.xml_ns;
        if (std.mem.eql(u8, prefix, "xmlns")) return root.xmlns_ns;
        if (self.findUri(prefix)) |uri| return self.opened(uri);
        return if (prefix.len == 0) "" else null;
    }

    /// Input bytes consumed so far: the end of the last event, or after an
    /// error where it was found (the start of a faulty tag, else the byte).
    pub fn offset(self: *const Reader) u64 {
        return self.dropped + self.pos;
    }

    // ── the window ──────────────────────────────────────────────────────────

    /// Read some more into the window, `buf[pos..]` kept (it may move). False
    /// at the end of the input; true is no promise that anything came.
    fn more(self: *Reader) Error!bool {
        if (self.eof) return false;
        if (self.end == self.buf.len) {
            if (self.pos > 0) {
                const rest = self.buf[self.pos..self.end];
                @memmove(self.buf[0..rest.len], rest);
                self.dropped += self.pos;
                self.pos = 0;
                self.end = rest.len;
            } else {
                const size = if (self.buf.len == 0) @max(self.options.buffer_size, 16) else self.buf.len *| 2;
                self.buf = try self.gpa.realloc(self.buf, size);
            }
        }
        var into = [1][]u8{self.buf[self.end..]};
        self.end += self.input.readVec(&into) catch |e| switch (e) {
            error.EndOfStream => {
                self.eof = true;
                return false;
            },
            error.ReadFailed => return error.ReadFailed,
        };
        return true;
    }

    /// The byte `i` places after `pos`, or null past the end of the input.
    fn byteAt(self: *Reader, i: usize) Error!?u8 {
        while (self.end - self.pos <= i) {
            if (!try self.more()) return null;
        }
        return self.buf[self.pos + i];
    }

    /// Does the input go on with `s`, `i` places after `pos`? Reads no
    /// further than the first difference.
    fn startsAt(self: *Reader, i: usize, s: []const u8) Error!bool {
        for (s, i..) |want, k| {
            if (try self.byteAt(k) != want) return false;
        }
        return true;
    }

    fn skipWs(self: *Reader) Error!void {
        while (try self.byteAt(0)) |c| {
            if (!isWs(c)) return;
            self.pos += 1;
        }
    }

    /// Length of the UTF-8 sequence that starts with `first` (>= 0x80), `i`
    /// places after `pos`, once it is checked.
    fn sequenceAt(self: *Reader, i: usize, first: u8) Error!struct { usize, u21 } {
        const len = std.unicode.utf8ByteSequenceLength(first) catch return error.InvalidCharacter;
        if (try self.byteAt(i + len - 1) == null) return error.InvalidCharacter;
        const cp = std.unicode.utf8Decode(self.buf[self.pos + i ..][0..len]) catch return error.InvalidCharacter;
        return .{ len, cp };
    }

    // ── document level ──────────────────────────────────────────────────────

    fn advance(self: *Reader) Error!Event {
        if (!self.started) {
            self.started = true;
            if (try self.readStart()) |d| return .{ .declaration = d };
        }
        if (self.run) |run| return self.readRun(run);
        if (self.empty_element) {
            self.empty_element = false;
            return self.closeElement();
        }
        while (try self.byteAt(0)) |c| {
            if (c == '<') {
                if (try self.readMarkup()) |event| return event;
            } else if (self.frames.items.len != 0) {
                return self.readRun(.text);
            } else if (isWs(c)) {
                self.pos += 1;
            } else return error.TrailingContent;
        }
        if (self.frames.items.len != 0) return error.UnclosedElement;
        if (!self.root_seen) return error.NoRootElement;
        return .end_of_document;
    }

    /// Byte-order mark, encoding, XML declaration.
    fn readStart(self: *Reader) Error!?Declaration {
        const bom: usize = if (try self.startsAt(0, "\xEF\xBB\xBF")) 3 else 0;
        var len = bom;
        const declared = try self.startsAt(bom, "<?xml") and isWs(try self.byteAt(bom + 5) orelse 0);
        if (declared) {
            // A "?>" in a value of the declaration makes it invalid, so the
            // first one is its end.
            len += "<?xml".len;
            while (!try self.startsAt(len, "?>")) : (len += 1) {
                if (len - bom + 2 >= self.options.max_tag_len) return error.TagTooLong;
                if (try self.byteAt(len) == null) break;
            } else len += 2;
        } else {
            // Enough for `encodingOf` to see UTF-16.
            _ = try self.byteAt(3);
            len = @min(self.end - self.pos, 4);
        }
        const start = self.buf[self.pos..][0..len];
        if (try internal.encodingOf(start) != .utf8) return error.UnsupportedEncoding;
        self.pos += bom;
        if (!declared) return null;
        const p = &self.tag_parser;
        p.src = start[bom..];
        p.i = 0;
        var d: Declaration = .{ .version = "", .encoding = "", .standalone = null };
        try p.parseXmlDecl(&d.version, &d.encoding, &d.standalone);
        self.pos += p.i;
        return d;
    }

    /// What starts with the `<` at `pos`; null for a DOCTYPE.
    fn readMarkup(self: *Reader) Error!?Event {
        const c = try self.byteAt(1) orelse return error.UnexpectedEof;
        switch (c) {
            '/' => return try self.readEndTag(),
            '?' => return try self.readPi(),
            '!' => {},
            else => return try self.readStartTag(),
        }
        if (try self.startsAt(2, "--")) {
            self.pos += "<!--".len;
            return try self.readRun(.comment);
        }
        if (try self.startsAt(2, "[CDATA[")) {
            if (self.frames.items.len == 0) return error.TrailingContent;
            self.pos += "<![CDATA[".len;
            return try self.readRun(.cdata);
        }
        if (!try self.startsAt(2, "DOCTYPE")) return error.UnexpectedChar;
        // XML 1.0 [22]: one doctypedecl, in the prolog, before the root.
        if (self.root_seen or self.doctype_seen) return error.UnexpectedChar;
        if (self.options.doctype == .reject) return error.DoctypeForbidden;
        self.doctype_seen = true;
        self.pos += "<!DOCTYPE".len;
        try self.skipDoctype();
        return null;
    }

    fn skipDoctype(self: *Reader) Error!void {
        if (!isWs(try self.byteAt(0) orelse 0)) return error.UnexpectedChar;
        try self.skipWs();
        // No character of a name means anything to `end`.
        _ = try self.parseLoadedName(TagParser.parseNameRaw);
        var end: internal.DoctypeEnd = .{};
        while (try self.byteAt(0)) |c| {
            const n = if (c < 0x80) 1 else (try self.sequenceAt(0, c))[0];
            self.pos += n;
            if (try end.push(c)) return;
        }
        return error.UnexpectedEof;
    }

    /// Load the bytes at `pos` up to one that cannot be part of a Name, and
    /// give them to `parse`.
    fn parseLoadedName(self: *Reader, parse: *const fn (*TagParser) root.ParseError![]const u8) Error![]const u8 {
        var len: usize = 0;
        while (try self.byteAt(len)) |c| {
            len += 1;
            if (c < 0x80 and !root.isNameChar(c)) break;
            // Longer than any name allowed, or not a name.
            if (len > self.options.max_name_len) return error.NameTooLong;
        }
        const p = &self.tag_parser;
        p.src = self.buf[self.pos..][0..len];
        p.i = 0;
        return parse(p);
    }

    fn readPi(self: *Reader) Error!Event {
        self.pos += "<?".len;
        const target = try self.parseLoadedName(TagParser.parsePiTarget);
        // The data may push the target out of the window.
        self.pi_target.clearRetainingCapacity();
        try self.pi_target.appendSlice(self.gpa, target);
        self.pos += target.len;
        if (!try self.startsAt(0, "?>")) {
            if (!isWs(try self.byteAt(0) orelse 0)) return error.UnexpectedChar;
            try self.skipWs();
        }
        return self.readRun(.pi);
    }

    // ── character data ──────────────────────────────────────────────────────

    /// The next piece of the run at `pos`, whose opening markup is consumed;
    /// on the last piece the closing markup is consumed too.
    fn readRun(self: *Reader, run: Run) Error!Event {
        self.run = run;
        const max = @max(self.options.max_piece, 4);
        self.piece.clearRetainingCapacity();
        try self.piece.appendSlice(self.gpa, self.carry[0..self.carry_len]);
        self.carry_len = 0;
        const plain = &plain_bytes[@backingInt(run)];
        // The piece is `self.piece` followed by `len` bytes at `pos`.
        var len: usize = 0;
        // Leave `offset` at the character that is wrong; `takeRun` may or may
        // not have moved `pos` close to it.
        errdefer self.pos += len;
        const last = while (true) {
            const room = max - self.piece.items.len - len;
            const ahead = self.buf[self.pos + len .. self.end];
            const limit = @min(ahead.len, room);
            var k: usize = 0;
            while (k < limit and plain[ahead[k]]) k += 1;
            len += k;
            // No case below looks at more than 4 bytes. When this run leaves no
            // room for them, move it out rather than grow the window.
            if (self.end - self.pos - len < 4 and len + 4 > self.buf.len) try self.takeRun(&len);
            const c = try self.byteAt(len) orelse return switch (run) {
                .text => error.UnclosedElement,
                .cdata => error.MalformedCData,
                .comment => error.MalformedComment,
                .pi => error.MalformedPI,
            };
            const size: usize = switch (c) {
                '<' => if (run == .text) break true else 1,
                ']' => switch (run) {
                    .text => if (try self.startsAt(len, "]]>")) return error.MalformedCData else 1,
                    .cdata => if (try self.startsAt(len, "]]>")) break true else 1,
                    else => 1,
                },
                '-' => size: {
                    if (run != .comment or !try self.startsAt(len, "--")) break :size 1;
                    // "--" may only appear as the closing "-->".
                    if (!try self.startsAt(len, "-->")) return error.MalformedComment;
                    break true;
                },
                '?' => if (run == .pi and try self.startsAt(len, "?>")) break true else 1,
                '&' => if (run != .text) 1 else {
                    try self.takeRun(&len);
                    const n = try self.readReference(&self.carry);
                    if (n > max - self.piece.items.len) {
                        self.carry_len = n;
                        break false;
                    }
                    try self.piece.appendSlice(self.gpa, self.carry[0..n]);
                    continue;
                },
                '\r' => {
                    if (k == room) break false;
                    try self.takeRun(&len);
                    try self.piece.append(self.gpa, '\n');
                    const crlf = try self.byteAt(1) == '\n';
                    self.pos += if (crlf) 2 else 1;
                    continue;
                },
                else => size: {
                    if (c < 0x80) {
                        if (c < 0x20 and c != '\t' and c != '\n') return error.InvalidCharacter;
                        break :size 1;
                    }
                    const n, const cp = try self.sequenceAt(len, c);
                    if (!root.isXmlChar(cp)) return error.InvalidCharacter;
                    break :size n;
                },
            };
            if (size > max - self.piece.items.len - len) break false;
            len += size;
        };
        const bytes = if (self.piece.items.len == 0) self.buf[self.pos..][0..len] else bytes: {
            try self.piece.appendSlice(self.gpa, self.buf[self.pos..][0..len]);
            break :bytes self.piece.items;
        };
        self.pos += len;
        if (last) {
            self.run = null;
            self.pos += switch (run) {
                .text => 0,
                .cdata, .comment => 3,
                .pi => 2,
            };
        }
        const piece: Piece = .{ .bytes = bytes, .last = last };
        return switch (run) {
            .text => .{ .text = piece },
            .cdata => .{ .cdata = piece },
            .comment => .{ .comment = piece },
            .pi => .{ .pi = .{ .target = self.pi_target.items, .data = bytes, .last = last } },
        };
    }

    /// Move the `len` bytes at `pos` from the window to `piece`.
    fn takeRun(self: *Reader, len: *usize) Error!void {
        try self.piece.appendSlice(self.gpa, self.buf[self.pos..][0..len.*]);
        self.pos += len.*;
        len.* = 0;
    }

    /// Consume the reference at `pos` in character data; its expansion goes
    /// into `out`. A character reference may be of any length ("&#0…065;").
    fn readReference(self: *Reader, out: *[4]u8) Error!usize {
        if (try self.byteAt(1) == '#') {
            self.pos += "&#".len;
            var ref: internal.Reference = .{};
            while (try self.byteAt(0)) |c| {
                self.pos += 1;
                if (c == ';') return std.unicode.utf8Encode(try ref.finish(), out) catch error.InvalidCharRef;
                try ref.push(c);
            }
            return error.UndefinedEntity;
        }
        // The longest name there is to find is "apos" or "quot".
        for (1..6) |i| {
            if (try self.byteAt(i) != ';') continue;
            out[0] = internal.entity(self.buf[self.pos + 1 ..][0 .. i - 1]) orelse return error.UndefinedEntity;
            self.pos += i + 1;
            return 1;
        }
        return error.UndefinedEntity;
    }

    // ── tags ────────────────────────────────────────────────────────────────

    /// The tag at `pos`, up to and including the first `>` outside quotes. In
    /// a malformed tag it can end sooner: at a `<`, which no tag may contain,
    /// or at the end of the input. The parser then fails before it needs more.
    fn loadTag(self: *Reader) Error![]const u8 {
        var i: usize = 1;
        var quote: u8 = 0;
        while (true) {
            const ahead = self.buf[self.pos..self.end];
            for (ahead[i..@max(i, @min(ahead.len, self.options.max_tag_len))]) |c| {
                i += 1;
                switch (c) {
                    '<' => return ahead[0..i],
                    '>' => if (quote == 0) return ahead[0..i],
                    '"', '\'' => if (quote == 0) {
                        quote = c;
                    } else if (quote == c) {
                        quote = 0;
                    },
                    else => {},
                }
            }
            if (i >= self.options.max_tag_len) return error.TagTooLong;
            if (!try self.more()) return self.buf[self.pos..self.end];
        }
    }

    /// A start tag as the parser reads it, before anything is resolved.
    const StartTag = struct {
        len: usize,
        raw_name: []const u8,
        prefix_len: usize,
        empty: bool,
        decls: []const root.NsDecl,
        attributes: []root.Attribute,
    };

    fn parseStartTag(self: *Reader, src: []const u8) Error!StartTag {
        _ = self.tag_arena.reset(.retain_capacity);
        const p = &self.tag_parser;
        p.a = self.tag_arena.allocator();
        p.src = src;
        p.i = 1;
        const name = try p.parseName();
        const raw_name = src[1..p.i];
        if (self.frames.items.len >= self.options.max_depth) return error.MaxDepthExceeded;
        self.raw_attrs.clearRetainingCapacity();
        try p.parseRawAttrs(self.gpa, &self.raw_attrs);
        const empty = try p.parseTagEnd();
        for (self.raw_attrs.items) |a| {
            if (a.value.len > self.options.max_attribute_value) return error.AttributeValueTooLong;
        }
        self.ns_decls.clearRetainingCapacity();
        self.attributes.clearRetainingCapacity();
        try p.splitAttrs(self.gpa, self.raw_attrs.items, &self.ns_decls, &self.attributes);
        if (std.mem.eql(u8, name.prefix, "xmlns")) return error.NamespaceError;
        return .{
            .len = p.i,
            .raw_name = raw_name,
            .prefix_len = name.prefix.len,
            .empty = empty,
            .decls = self.ns_decls.items,
            .attributes = self.attributes.items,
        };
    }

    fn readStartTag(self: *Reader) Error!Event {
        if (self.root_seen and self.frames.items.len == 0) return error.MultipleRootElements;
        // Mostly the whole tag is in the window already, and `loadTag` would
        // only scan it once more. When this fails, or gets past the limit, the
        // tag alone decides, so that what else is in the window does not.
        const tag: StartTag = ahead: {
            if (self.parseStartTag(self.buf[self.pos..self.end])) |t| {
                if (t.len <= self.options.max_tag_len) break :ahead t;
            } else |_| {}
            break :ahead try self.parseStartTag(try self.loadTag());
        };
        const uri = try self.openElement(tag);
        const tag_offset: usize = @truncate(self.offset());
        for (tag.attributes) |*a| {
            if (a.prefix.len != 0) a.uri = self.resolveNs(a.prefix) orelse return error.UndeclaredNamespacePrefix;
            a.span.start +%= tag_offset;
            a.span.end +%= tag_offset;
        }
        try self.tag_parser.checkDuplicateAttrs(tag.attributes);

        self.pos += tag.len;
        self.root_seen = true;
        self.empty_element = tag.empty;
        return .{ .element_start = .{
            .name = nameOf(tag.raw_name, tag.prefix_len, uri),
            .attributes = tag.attributes,
            .ns_decls = tag.decls,
        } };
    }

    fn readEndTag(self: *Reader) Error!Event {
        if (self.frames.last()) |frame| {
            // The usual end tag: the open name and nothing else.
            const len = "</".len + frame.len + ">".len;
            const ahead = self.buf[self.pos..self.end];
            if (len <= @min(ahead.len, self.options.max_tag_len) and ahead[len - 1] == '>' and
                std.mem.eql(u8, ahead["</".len .. len - 1], self.open.items[frame.at..][0..frame.len]))
            {
                self.pos += len;
                return self.closeElement();
            }
        }
        const tag = try self.loadTag();
        const p = &self.tag_parser;
        p.src = tag;
        p.i = 0;
        const name = try p.parseEndTagName();
        const frame = self.frames.last() orelse return error.MismatchedTag;
        // The two halves are slices of one raw name.
        const raw_len = name.local.len + if (name.prefix.len == 0) 0 else name.prefix.len + 1;
        if (!std.mem.eql(u8, tag["</".len..][0..raw_len], self.open.items[frame.at..][0..frame.len])) return error.MismatchedTag;
        self.pos += tag.len;
        return self.closeElement();
    }

    // ── open elements ───────────────────────────────────────────────────────

    /// Up to this many open bindings `findUri` does not hash.
    const linear_bindings = 8;

    /// The URI of the innermost declaration of `prefix`.
    fn findUri(self: *const Reader, prefix: []const u8) ?Range {
        // Not `bindings`: growing the buckets for one can fail.
        if (self.buckets.len == 0) return null;
        // A few bindings are walked, innermost first: cheaper than hashing the
        // prefix of every element, and bounded whatever the prefixes are.
        if (self.bindings.items.len <= linear_bindings) {
            var i = self.bindings.items.len;
            while (i > 0) {
                i -= 1;
                const b = self.bindings.items[i];
                if (std.mem.eql(u8, self.opened(b.prefix), prefix)) return b.uri;
            }
            return null;
        }
        const hash = self.hashPrefix(prefix);
        var at = self.buckets[hash & (self.buckets.len - 1)];
        while (at) |i| {
            const b = self.bindings.items[i];
            if (b.hash == hash) keyedhash.countCompare();
            if (b.hash == hash and std.mem.eql(u8, self.opened(b.prefix), prefix)) return b.uri;
            at = b.next;
        }
        return null;
    }

    /// Bucket hash of a namespace prefix.
    fn hashPrefix(self: *const Reader, prefix: []const u8) u32 {
        return @truncate(self.tag_parser.key.hash(prefix));
    }

    fn opened(self: *const Reader, r: Range) []const u8 {
        return self.open.items[r.at..][0..r.len];
    }

    /// Returns the element's namespace.
    fn openElement(self: *Reader, tag: StartTag) Error![]const u8 {
        const raw_name, const decls = .{ tag.raw_name, tag.decls };
        var need = raw_name.len + decls.len * @sizeOf(Binding);
        for (decls) |d| need += d.prefix.len + d.uri.len;
        const used = self.open.items.len + self.bindings.items.len * @sizeOf(Binding);
        if (need > self.options.max_open_bytes -| used) return error.OpenElementsTooLarge;

        try self.frames.append(self.gpa, .{
            .at = self.open.items.len,
            .len = raw_name.len,
            .prefix_len = tag.prefix_len,
            .uri = null,
            .outer_bindings = self.bindings.items.len,
        });
        try self.open.appendSlice(self.gpa, raw_name);
        for (decls) |d| {
            const prefix = try self.keep(d.prefix);
            const uri = try self.keep(d.uri);
            try self.bindings.append(self.gpa, .{ .prefix = prefix, .uri = uri, .hash = self.hashPrefix(d.prefix), .next = null });
        }
        const n = self.bindings.items.len;
        if (n > self.buckets.len) {
            var size: usize = @max(16, self.buckets.len);
            while (size < n) size *= 2;
            const buckets = try self.gpa.alloc(?usize, size);
            @memset(buckets, null);
            self.gpa.free(self.buckets);
            self.buckets = buckets;
            for (0..n) |i| self.link(i);
        } else for (n - decls.len..n) |i| self.link(i);

        const prefix = raw_name[0..tag.prefix_len];
        if (std.mem.eql(u8, prefix, "xml")) return root.xml_ns;
        const uri = self.findUri(prefix) orelse
            return if (prefix.len == 0) "" else error.UndeclaredNamespacePrefix;
        self.frames.items[self.frames.items.len - 1].uri = uri;
        return self.opened(uri);
    }

    fn keep(self: *Reader, s: []const u8) Error!Range {
        const at = self.open.items.len;
        try self.open.appendSlice(self.gpa, s);
        return .{ .at = at, .len = s.len };
    }

    fn link(self: *Reader, i: usize) void {
        const b = &self.bindings.items[i];
        const bucket = &self.buckets[b.hash & (self.buckets.len - 1)];
        b.next = bucket.*;
        bucket.* = i;
    }

    fn closeElement(self: *Reader) Event {
        const f = self.frames.pop().?;
        // The bytes stay where they are until the next element is opened.
        const raw = self.open.items[f.at..][0..f.len];
        const uri = if (f.uri) |r| self.opened(r) else if (f.prefix_len == 0) "" else root.xml_ns;
        while (self.bindings.items.len > f.outer_bindings) {
            const b = self.bindings.pop().?;
            self.buckets[b.hash & (self.buckets.len - 1)] = b.next;
        }
        self.open.items.len = f.at;
        return .{ .element_end = nameOf(raw, f.prefix_len, uri) };
    }
};

/// `raw` is `local` or `prefix:local`.
fn nameOf(raw: []const u8, prefix_len: usize, uri: []const u8) Name {
    return .{
        .prefix = raw[0..prefix_len],
        .local = raw[if (prefix_len == 0) 0 else prefix_len + 1..],
        .uri = uri,
    };
}

/// Per `Run`: the bytes that stand for themselves and cannot start anything
/// else, so a stretch of them needs no closer look.
const plain_bytes: [4][256]bool = blk: {
    @setEvalBranchQuota(4000);
    var t: [4][256]bool = @splat(@splat(false));
    for (&t, [_][]const u8{ "<&]", "]", "-", "?" }) |*plain, special| {
        for (0x20..0x80) |c| plain[c] = std.mem.findScalar(u8, special, c) == null;
        plain['\t'] = true;
        plain['\n'] = true;
    }
    break :blk t;
};

test "Reader: the innermost declaration wins on both sides of the linear lookup" {
    const gpa = std.testing.allocator;
    const depth = 3 * Reader.linear_bindings;
    var doc: std.ArrayList(u8) = .empty;
    defer doc.deinit(gpa);
    // Level i declares its own prefix and rebinds `p`.
    for (0..depth) |i| try doc.print(gpa, "<p:e xmlns:p=\"urn:{d}\" xmlns:q{d}=\"urn:q{d}\"><q0:x/><p:y/>", .{ i, i, i });
    for (0..depth) |_| try doc.print(gpa, "<p:z/></p:e>", .{});

    var in: std.Io.Reader = .fixed(doc.items);
    var r: Reader = .init(gpa, &in, .{});
    defer r.deinit();
    var level: usize = 0;
    var seen: usize = 0;
    var buf: [32]u8 = undefined;
    while (true) switch (try r.next()) {
        .end_of_document => break,
        .element_start => |e| {
            const local = e.name.local;
            if (std.mem.eql(u8, local, "e")) level += 1;
            const want = if (std.mem.eql(u8, local, "x")) "urn:q0" else try std.fmt.bufPrint(&buf, "urn:{d}", .{level - 1});
            try std.testing.expectEqualStrings(want, e.name.uri);
            seen += 1;
        },
        .element_end => |n| if (std.mem.eql(u8, n.local, "e")) {
            level -= 1;
        },
        else => {},
    };
    try std.testing.expectEqual(@as(usize, 4 * depth), seen);
}
