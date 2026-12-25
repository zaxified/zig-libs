// SPDX-License-Identifier: MIT

//! h1 — pure HTTP/1.1 wire framing. No sockets, no allocation: everything
//! operates on `std.Io.Reader`/`std.Io.Writer` interfaces and caller buffers,
//! so it is fully testable offline and shared by the client and the server.
//!
//! Contents: message-head reader, response-head parser (`ResponseHead`,
//! client side), request-head parser (`RequestHead`, server side), chunked
//! transfer-coding decoder (`ChunkedReader`) and encoder (`ChunkedWriter`),
//! and a Content-Length bounded body reader that detects truncation
//! (`ContentLengthReader`).

const std = @import("std");
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const Limit = std.Io.Limit;

// ── head reading ────────────────────────────────────────────────────────────

pub const ReadHeadError = error{
    /// Transport failed mid-head; see the underlying reader for diagnostics.
    ReadFailed,
    /// Peer closed the connection before completing the head.
    ConnectionClosed,
    /// The head (or a single line of it) exceeds the provided buffer.
    HeadTooLarge,
    /// A head line ended in a bare LF (no preceding CR) — see `readHead`.
    MalformedHead,
};

/// One line as `takeLineInto` produced it.
const Line = struct {
    /// The line with its original `\r\n`, as far as it fit the destination.
    bytes: []u8,
    /// The line was longer than the destination; the excess was consumed off
    /// the wire and dropped, so the reader is still positioned on the next
    /// line either way.
    overflow: bool,
    /// The line is the empty one — nothing but its terminator. Reported
    /// separately from `bytes` because a caller may pass no destination at
    /// all and still need to recognise the end of a header section.
    blank: bool,
    /// Total bytes this line occupied on the wire, INCLUDING any dropped
    /// for overflowing `dest` (unlike `bytes.len`, which is clamped to
    /// `dest`). A caller that needs to bound how much wire a line class can
    /// cost — even one it passes an empty or tiny `dest` to discard into —
    /// reads this, not `bytes.len` (A1 http F5: the chunked trailer section
    /// used `dest.len == 0` for discarded lines, so nothing about `bytes`
    /// could have bounded it).
    raw_len: usize,
    /// The `\n` that ended the line was not preceded by `\r` on the wire —
    /// read from the wire, not from `bytes`, so it holds however much of the
    /// line `dest` kept.
    bare_lf: bool,
};

/// Read one `\n`-terminated line into `dest`, scanning what has arrived and
/// consuming it as it goes.
///
/// ⭐ The contiguity this asks of `r` is **one byte**, not one line. That is
/// the whole difference from `Reader.takeDelimiterInclusive`, which needs the
/// line whole in the reader's buffer and reports `StreamTooLong` when it
/// cannot have it. A reader whose buffer is a frame or a record — one that
/// hands out whatever arrived and cannot join two of them — therefore serves
/// this, and the line length stops being bounded by the reader's buffer and
/// starts being bounded by `dest`, which is the caller's to size.
///
/// The copy is not new work: every caller here was already copying the line
/// out of the reader's buffer into a buffer of its own.
///
/// `LineCut`: the read failed when octets of the line were gone from `r`. They
/// are lost, so `r` stands within a line and nobody may read a line from it
/// again: what comes next would be taken for the line's beginning. A
/// `ReadFailed` lost nothing.
fn takeLineInto(r: *Reader, dest: []u8) error{ ReadFailed, LineCut, EndOfStream }!Line {
    var len: usize = 0;
    var overflow = false;
    var blank = true;
    // Raw byte count of the line seen so far, INCLUDING bytes dropped for
    // being past `dest`'s capacity (`len` is clamped to `dest.len` and
    // cannot tell a two-byte line from a longer one when `dest` is empty —
    // exactly the case `body_crlf`/`trailers` call with below). A genuine
    // terminator is `\r\n`, i.e. raw_len == 2; anything else composed only
    // of `\r`/`\n` bytes (a bare `\n`, or `\r\r\n`, …) is a malformed line
    // that must NOT be mistaken for the terminator (A1 http F4: a bare LF
    // silently ended the head / the chunk trailer / the post-chunk CRLF,
    // letting a smuggled second message ride along as if it were body).
    var raw_len: usize = 0;
    // Last byte consumed so far: the `\r` that makes a terminator a CRLF can
    // arrive in an earlier read than its `\n`.
    var prev: ?u8 = null;
    while (true) {
        const avail = r.peekGreedy(1) catch |err| switch (err) {
            error.ReadFailed => return if (raw_len == 0) error.ReadFailed else error.LineCut,
            error.EndOfStream => return error.EndOfStream,
        };
        const nl = std.mem.findScalar(u8, avail, '\n');
        const take = if (nl) |i| i + 1 else avail.len;
        const before_nl: ?u8 = if (nl) |i| (if (i > 0) avail[i - 1] else prev) else null;
        raw_len += take;
        // Only worth scanning while it could still be blank, which is only
        // ever the terminator line and the first byte settles it.
        if (blank) for (avail[0..take]) |b| {
            if (b != '\r' and b != '\n') {
                blank = false;
                break;
            }
        };
        const n = @min(take, dest.len - len);
        @memcpy(dest[len..][0..n], avail[0..n]);
        len += n;
        if (n < take) overflow = true;
        prev = avail[take - 1];
        r.toss(take);
        if (nl != null) return .{
            .bytes = dest[0..len],
            .overflow = overflow,
            .blank = blank and raw_len == 2,
            .raw_len = raw_len,
            .bare_lf = before_nl != '\r',
        };
    }
}

/// Read one HTTP/1.x message head (status/request line + header lines) off
/// `r` into `buf`, consuming the terminating blank line. Returns the raw head
/// block — lines with their original `\r\n` endings, blank terminator
/// excluded.
///
/// A line is bounded by `buf` and by nothing else: this reads incrementally,
/// so `r` is never asked for more contiguous bytes than it has. That is what
/// lets a server run h1 over a reader that hands out one TLS record or one
/// frame at a time.
///
/// A line ended by a bare LF is `MalformedHead` the moment it arrives — this
/// module does not take RFC 9112 §2.2's bare-LF leniency (see `stripCrlf`).
/// On the spot, because waiting for a CRLF terminator instead left a head
/// whose every line ends in a bare LF with no end at all: the peer got no
/// answer until a deadline closed the connection. And as an error, not as a
/// block handed on for the parse to refuse: a bare LF in the terminator's
/// place leaves the block ending `\r\n\n`, which the parse reads as a valid
/// head (A1 http F4 again). The reader is left mid-head either way, as it is
/// by a read that fails: no other head can be read from it after an error.
pub fn readHead(r: *Reader, buf: []u8) ReadHeadError![]const u8 {
    var len: usize = 0;
    var skipped: usize = 0;
    while (true) {
        const line = takeLineInto(r, buf[len..]) catch |err| switch (err) {
            error.ReadFailed, error.LineCut => return error.ReadFailed,
            error.EndOfStream => return error.ConnectionClosed,
        };
        // Before `overflow`, not after: the terminator is two bytes that are
        // never kept, so a head whose lines fill `buf` exactly still ends
        // successfully -- which is what the previous implementation did, and
        // the difference would otherwise be an off-by-two in the head limit.
        // RFC 9112 §2.2: a recipient expecting a request-line SHOULD ignore
        // at least one empty line before it (clients that append a CRLF to a
        // body leave one in front of the next request). hyper and llhttp
        // skip them; so does this, but the skipped bytes count against the
        // head limit, so a peer cannot keep the reader busy on blank lines.
        if (line.blank and len == 0) {
            skipped += 2;
            if (skipped > buf.len) return error.HeadTooLarge;
            continue;
        }
        if (line.blank) return buf[0..len];
        if (line.overflow) return error.HeadTooLarge;
        len += line.bytes.len;
        if (line.bare_lf) return error.MalformedHead;
    }
}

/// RFC 9112 §5.2 for a user agent: "MUST replace each received obs-fold with
/// one or more SP octets prior to interpreting the field value". In place,
/// over a block from `readHead`: every CRLF that is followed by SP or HTAB
/// becomes two SP, so the continuation joins the field above and the block
/// keeps its length (slices into it stay valid). The status line's own CRLF
/// is left alone -- whitespace before the first field is §2.2's case, and
/// the parse refuses it. Servers do not call this: a request with obs-fold
/// is refused (§5.2 lets a server choose, and refusing is the smuggling-safe
/// choice).
pub fn unfoldObsFold(block: []u8) void {
    const first_eol = std.mem.find(u8, block, "\r\n") orelse return;
    var i = first_eol + 2;
    while (std.mem.findPos(u8, block, i, "\r\n")) |at| : (i = at + 2) {
        if (at + 2 < block.len and (block[at + 2] == ' ' or block[at + 2] == '\t')) {
            block[at] = ' ';
            block[at + 1] = ' ';
        }
    }
}

fn trimLineEnd(line: []const u8) []const u8 {
    return std.mem.trimEnd(u8, line, "\r\n");
}

// ── header fields (shared by request + response heads) ─────────────────────

pub const HeadParseError = error{
    /// Not a syntactically valid HTTP/1.x message head.
    MalformedHead,
    /// An HTTP version this module does not speak (e.g. HTTP/2 on the wire).
    UnsupportedVersion,
};

pub const HeaderEntry = struct { name: []const u8, value: []const u8 };

/// Strict line unwrap for a CRLF-framed head: `raw` is one segment of the
/// block split on `\n`, and must carry the preceding `\r`. RFC 9112 §2.2
/// permits (does not require) a recipient to recognize a bare LF as a line
/// terminator ("a recipient MAY recognize a single LF as a line terminator
/// and ignore any preceding CR") — this module deliberately does NOT take
/// that leniency: accepting a bare LF opens a request-smuggling desync where
/// a front-end and back-end disagree on message framing (confirmed
/// divergent from `h11`, an independent HTTP/1.1 state machine that DOES
/// exercise the RFC's leniency — see `h11_interop.zig`). Returns the line
/// with its trailing CR removed, or `error.MalformedHead` if the CR is
/// missing (a bare-LF terminator). Callers must skip the trailing empty
/// split (the segment after the final CRLF) before calling this.
fn stripCrlf(raw: []const u8) HeadParseError![]const u8 {
    if (raw.len == 0 or raw[raw.len - 1] != '\r') return error.MalformedHead;
    return raw[0 .. raw.len - 1];
}

// Byte-class tables for the head parser's hot loops: a 256-entry table
// turns each RFC character-class test into one load and one branch. The
// switch-form predicate (`isTchar`) stays the readable definition and the
// table is derived from it at comptime, so the two cannot drift.
const tchar_table: [256]bool = blk: {
    var t: [256]bool = @splat(false);
    for (0..256) |c| t[c] = isTchar(c);
    break :blk t;
};

/// A non-empty RFC 9110 §5.6.2 token: what a method name, a field name and
/// a transfer-coding are made of. The one definition every path that admits
/// a name — inbound h1 (`parseHeaderLine`), inbound h2 (`h2_server`, on top
/// of its own lowercase rule), outbound `Client` and `ResponseWriter` — is
/// held to, so a name one side accepts is a name the other side would
/// have produced.
pub fn isToken(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |c| if (!tchar_table[c]) return false;
    return true;
}

/// RFC 9110 §5.5 field-value bytes only: VCHAR / obs-text / SP / HTAB. A
/// CR, LF, NUL — the header-injection bytes — or any other control byte
/// fails it. This is the SAME predicate the inbound h1 parser applies, so a
/// value that reaches a handler over h2 (where the field arrives HPACK-
/// framed and is re-serialized into a CRLF block) or leaves through the
/// client (where it is written into one) is held to what h1 would have
/// accepted on the wire.
///
/// Constant time in the value's bytes (2026-10-18): the values it sees are
/// `Authorization`, `Cookie` and API keys, so no byte may index a table or
/// pick a branch. 16-byte vectors from 16 bytes up (the tail as an
/// overlapping last vector), two overlapping SWAR words below; only the
/// length, which is public, chooses the path. Faster than the 256-entry
/// table it replaced from 5 bytes up (1.5–7×, standalone A/B, ReleaseFast).
pub fn isValidFieldValue(value: []const u8) bool {
    const n = value.len;
    if (n >= 16) {
        var acc: @Vector(16, u8) = @splat(0);
        var i: usize = 0;
        while (i + 16 <= n) : (i += 16) acc |= badValueLanes(value[i..][0..16].*);
        acc |= badValueLanes(value[n - 16 ..][0..16].*);
        return @reduce(.Or, acc) == 0;
    }
    if (n >= 8) {
        const a = std.mem.readInt(u64, value[0..8], .little);
        const b = std.mem.readInt(u64, value[n - 8 ..][0..8], .little);
        return badValueBytes(u64, a) | badValueBytes(u64, b) == 0;
    }
    if (n >= 4) {
        const a = std.mem.readInt(u32, value[0..4], .little);
        const b = std.mem.readInt(u32, value[n - 4 ..][0..4], .little);
        return badValueBytes(u32, a) | badValueBytes(u32, b) == 0;
    }
    if (n == 0) return true;
    return badValueBytes(u8, value[0]) | badValueBytes(u8, value[n / 2]) | badValueBytes(u8, value[n - 1]) == 0;
}

// field-value = *(field-vchar / SP / HTAB), field-vchar = VCHAR / obs-text
// (RFC 9110 §5.5): a control byte -- NUL, a bare CR, anything below 0x20
// but HTAB, or DEL -- cannot appear in a value, and is the classic vehicle
// for header injection. Bytes >= 0x80 are obs-text and stay legal.
// A lane is non-zero iff its byte is one of those.
inline fn badValueLanes(v: @Vector(16, u8)) @Vector(16, u8) {
    const V = @Vector(16, u8);
    const zero: V = @splat(0);
    const one: V = @splat(1);
    const below = @select(u8, v < @as(V, @splat(0x20)), one, zero);
    const not_tab = @select(u8, v != @as(V, @splat('\t')), one, zero);
    return (below & not_tab) | @select(u8, v == @as(V, @splat(0x7f)), one, zero);
}

// The same predicate per byte of a word (SWAR): the high bit of a byte lane
// is set iff that byte is a control byte other than HTAB, or DEL. Every step
// keeps each lane below 0x100, so no carry crosses into the next byte and
// the answer is exact per lane, not only "some lane".
inline fn badValueBytes(comptime T: type, x: T) T {
    const ones: T = std.math.maxInt(T) / 255; // 0x0101…
    const lo7 = ones * 0x7f;
    const hi = ones * 0x80;
    const below = ~(((x & lo7) + ones * 0x60) | x) & hi; // byte < 0x20
    const y9 = x ^ (ones * 0x09);
    const tab = ~(((y9 & lo7) + lo7) | y9) & hi; // byte == HTAB
    const y7f = x ^ lo7;
    const del = ~(((y7f & lo7) + lo7) | y7f) & hi; // byte == DEL
    return (below & ~tab) | del;
}

/// The bytes a request-target may consist of: a URI reference is ASCII (RFC
/// 3986 §2) and contains no whitespace or control byte, so a `:path` or a
/// request-line target with a space, a CR/LF or a NUL in it is not a target
/// at all — it is the classic vehicle for splitting the request line into a
/// second request. A `#` is not one of them either: no form of the target has
/// a fragment (RFC 9112 §3.2, RFC 9113 §8.3.1), and those who take one anyway
/// disagree on where the path ends: `/public#/../admin` is `/public` to nginx
/// and to hyper, and one path to Go, so a check in front and the server behind
/// it judge different paths (Envoy refuses it since CVE-2021-32779). `%23` is
/// data and stays. Shared by the h1 request line, the h2 `:path` and the
/// outbound client, for the same reason `isToken` is.
pub fn isValidRequestTarget(target: []const u8) bool {
    if (target.len == 0) return false;
    for (target) |c| if (c <= ' ' or c >= 0x7f or c == '#') return false;
    return true;
}

/// Strict header-line split (no obs-fold, no whitespace around the name);
/// the value is trimmed of optional whitespace. `line` must be non-empty and
/// already stripped of its line ending.
fn parseHeaderLine(line: []const u8) HeadParseError!HeaderEntry {
    // field-name = token (RFC 9110 §5.1): a name that is not a token is not
    // a header, and a server that stores it under whatever bytes it got has
    // let "Bad[Name", "Transfer\x00Encoding" and every non-ASCII spelling
    // through as headers nobody will ever match. One table-driven pass both
    // finds the colon and validates the name: the scan stops at the first
    // non-tchar, which must BE the colon — and that subsumes the old
    // explicit checks (obs-fold: ' '/'\t' is not a tchar, so a folded line
    // stops at 0; empty name: ':' first stops at 0 too).
    var i: usize = 0;
    while (i < line.len and tchar_table[line[i]]) i += 1;
    if (i == 0 or i >= line.len or line[i] != ':') return error.MalformedHead;
    const name = line[0..i];
    const value = std.mem.trim(u8, line[i + 1 ..], " \t");
    if (!isValidFieldValue(value)) return error.MalformedHead;
    return .{ .name = name, .value = value };
}

/// `Host = uri-host [ ":" port ]` (RFC 9112 §3.2): the characters a reg-name,
/// an IP-literal or a port can be made of, and nothing else. What it turns
/// away: an empty value on an origin-form request, a path ("h/x"), userinfo
/// ("u@h"), a second host after a comma, whitespace. Each of those is either
/// a smuggling vector against a front proxy that reads Host differently, or
/// a request no client sends. A server MUST answer such a request 400
/// (§3.2, last paragraph).
pub fn isValidHost(v: []const u8) bool {
    if (v.len == 0) return false;
    for (v) |c| switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9' => {},
        '-', '.', '_', '~', '%', ':', '[', ']', '!', '$', '&', '\'', '(', ')', '*', '+', ';', '=' => {},
        else => return false,
    };
    return true;
}

/// Lenient wire-order iterator over a raw header block (lines that fail to
/// split are skipped — parse validated them already).
pub const HeaderIterator = struct {
    lines: std.mem.SplitIterator(u8, .scalar),

    pub fn next(it: *HeaderIterator) ?HeaderEntry {
        while (it.lines.next()) |raw| {
            const line = trimLineEnd(raw);
            if (line.len == 0) continue;
            const colon = std.mem.findScalar(u8, line, ':') orelse continue;
            return .{
                .name = line[0..colon],
                .value = std.mem.trim(u8, line[colon + 1 ..], " \t"),
            };
        }
        return null;
    }
};

fn iterateHeaderBlock(block: []const u8) HeaderIterator {
    return .{ .lines = std.mem.splitScalar(u8, block, '\n') };
}

fn findHeader(block: []const u8, name: []const u8) ?[]const u8 {
    // The block was already validated by parse (names are tokens, so no
    // name contains ':'), which licenses a cheap shape probe per line: the
    // header can match only if the byte AT `name.len` is the colon. Almost
    // every non-matching line fails that one-byte test, so the per-line
    // cost of a lookup is a split and a load -- the full case-insensitive
    // compare and the value trim run only on a length-matching candidate.
    // (A shorter real name puts its ':' or the SP after it inside the
    // compared window, where `name` -- a token -- can never match it.)
    //
    // The lines are the ones `splitScalar(block, '\n')` yields, found 64
    // bytes at a time: one vector pass marks the window's '\n' bytes, each
    // line end is a `@ctz` (a `findScalar` per line was most of a lookup,
    // 2026-10-25). `findHeaderBySplit` is the reference the tests hold it to.
    var start: usize = 0;
    var base: usize = 0;
    while (base < block.len) {
        const w = @min(64, block.len - base);
        var mask = newlineMask(block[base..][0..w]);
        while (mask != 0) : (mask &= mask - 1) {
            const end = base + @ctz(mask);
            if (lineValue(block[start..end], name)) |v| return v;
            start = end + 1;
        }
        base += w;
    }
    return lineValue(block[start..], name);
}

/// `findHeader`'s per-line test (see there).
inline fn lineValue(raw: []const u8, name: []const u8) ?[]const u8 {
    if (raw.len <= name.len or raw[name.len] != ':') return null;
    if (!std.ascii.eqlIgnoreCase(raw[0..name.len], name)) return null;
    return std.mem.trim(u8, trimLineEnd(raw)[name.len + 1 ..], " \t");
}

/// Bit i set for each '\n' in `win` (at most 64 bytes): whole 16-byte
/// chunks, then one chunk overlapping the end (a byte seen twice sets the
/// same bit), so no byte loop for a window of 4 bytes or more.
fn newlineMask(win: []const u8) u64 {
    var m: u64 = 0;
    if (win.len >= 16) {
        var i: usize = 0;
        while (i + 16 <= win.len) : (i += 16) m |= byteMask(16, win, i);
        m |= byteMask(16, win, win.len - 16);
    } else if (win.len >= 8) {
        m = byteMask(8, win, 0) | byteMask(8, win, win.len - 8);
    } else if (win.len >= 4) {
        m = byteMask(4, win, 0) | byteMask(4, win, win.len - 4);
    } else {
        for (win, 0..) |c, i| m |= @as(u64, @intFromBool(c == '\n')) << @intCast(i);
    }
    return m;
}

inline fn byteMask(comptime w: usize, win: []const u8, at: usize) u64 {
    const V = @Vector(w, u8);
    const v: V = win[at..][0..w].*;
    const bits: @Int(.unsigned, w) = @bitCast(v == @as(V, @splat('\n')));
    return @as(u64, bits) << @intCast(at);
}

/// The plain form of `findHeader`, the reference its test compares against.
fn findHeaderBySplit(block: []const u8, name: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, block, '\n');
    while (lines.next()) |raw| {
        if (lineValue(raw, name)) |v| return v;
    }
    return null;
}

test "a WebSocket key is 16 octets in base64, whatever else has 24 characters" {
    try testing.expect(isWebSocketKey("dGhlIHNhbXBsZSBub25jZQ=="));
    for ([_][]const u8{
        "", "dGhlIHNhbXBsZSBub25jZQ", "dGhlIHNhbXBsZSBub25jZQ===", // the length
        "AAAAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAAA=", // 18 and 17 octets
        "!!!!!!!!!!!!!!!!!!!!!!==", "AAAAAAAAAAAAAAAAAAAAAB==",
        "========================",
    }) |key| try testing.expect(!isWebSocketKey(key));
}

test "findHeader agrees with the split-per-line form on random blocks of every length 0..300" {
    var prng: std.Random.DefaultPrng = .init(0x4ead);
    const rnd = prng.random();
    const names = [_][]const u8{ "a", "host", "authorization", "x-k", "content-length" };
    var buf: [300]u8 = undefined;
    const alphabet = "aAhHoOsStT:\n\r \t-xk";
    for (0..buf.len + 1) |len| {
        for (0..30) |_| {
            for (buf[0..len]) |*c| c.* = alphabet[rnd.uintLessThan(usize, alphabet.len)];
            // Plant a real line now and then, so matches are exercised too.
            if (len > 20 and rnd.boolean()) {
                const at = rnd.uintLessThan(usize, len - 20);
                @memcpy(buf[at..][0..10], "\nHost: v\r\n");
            }
            for (names) |n| {
                const want = findHeaderBySplit(buf[0..len], n);
                const got = findHeader(buf[0..len], n);
                try std.testing.expectEqual(want == null, got == null);
                if (want) |wv| {
                    try std.testing.expectEqual(wv.ptr, got.?.ptr);
                    try std.testing.expectEqual(wv.len, got.?.len);
                }
            }
        }
    }
}

/// First value of field `name` (case-insensitive) in a raw CRLF header/
/// trailer block, or null — for callers holding a block directly (e.g. a
/// request's captured chunked trailers).
pub fn blockHeader(block: []const u8, name: []const u8) ?[]const u8 {
    return findHeader(block, name);
}

/// Iterate a raw CRLF header/trailer block's fields in wire order.
pub fn blockIterator(block: []const u8) HeaderIterator {
    return iterateHeaderBlock(block);
}

/// Strictly parse a Content-Length value per RFC 9110 §8.6 grammar
/// (`Content-Length = 1*DIGIT`, ASCII `0`-`9` only). `std.fmt.parseInt`
/// is deliberately not used here: it accepts a leading `+` sign, `_`
/// digit-group separators, and `-0`, none of which are valid DIGIT
/// sequences — e.g. `+5`, `1_0`, `-0` would silently parse to `5`, `10`,
/// `0`. A fronting CDN/LB that forwards those raw bytes and disagrees
/// with our lenient parse is a request-smuggling desync risk, so any
/// non-digit byte (or an empty value) is rejected.
pub fn parseContentLengthStrict(value: []const u8) HeadParseError!u64 {
    if (value.len == 0) return error.MalformedHead;
    var n: u64 = 0;
    for (value) |c| {
        if (c < '0' or c > '9') return error.MalformedHead;
        n = std.math.mul(u64, n, 10) catch return error.MalformedHead;
        n = std.math.add(u64, n, c - '0') catch return error.MalformedHead;
    }
    return n;
}

/// Latch a Content-Length value; duplicates must agree (RFC 7230 §3.3.2).
fn latchContentLength(current: *?u64, value: []const u8) HeadParseError!void {
    const n = try parseContentLengthStrict(value);
    if (current.*) |prev| {
        if (prev != n) return error.MalformedHead; // conflicting lengths
    } else current.* = n;
}

// ── response head parsing ───────────────────────────────────────────────────

/// A parsed response head. All slices point into the head block passed to
/// `parse` — keep that buffer alive as long as the head is used.
pub const ResponseHead = struct {
    status: u16,
    reason: []const u8,
    /// True for `HTTP/1.0` (implies connection close unless keep-alive).
    http1_0: bool,
    /// Raw header lines (status line excluded), for `header`/`iterate`.
    header_block: []const u8,
    /// Parsed `Content-Length`, null if absent or overridden by chunked.
    content_length: ?u64 = null,
    /// `Transfer-Encoding` is exactly the one token `chunked`, on one field
    /// line -- the only framing coding this module decodes.
    chunked: bool = false,
    /// A `Transfer-Encoding` field is present at all. Set without `chunked`
    /// (another coding, `chunked` not alone, a second field line) the body is
    /// still transfer-coded in a way this module cannot undo: `Client`
    /// refuses the response. (Until 2026-10-05 `chunked` anywhere in any line
    /// framed the body as chunked and handed the rest over still coded --
    /// Go oracle.)
    has_transfer_encoding: bool = false,
    /// `Connection: close` was sent.
    connection_close: bool = false,
    /// `Connection: keep-alive` was sent. Only relevant for an `HTTP/1.0`
    /// response (`http1_0`) — 1.0 defaults to closing unless the server
    /// opts into persistence; an `HTTP/1.1` response is persistent by
    /// default regardless of this flag (`connection_close` is what matters
    /// there).
    connection_keep_alive: bool = false,

    /// Parse a raw head block as produced by `readHead` (lenient about bare
    /// `\n` line endings; strict about header syntax — no obs-fold, no
    /// whitespace before the colon, no conflicting Content-Length).
    pub fn parse(block: []const u8) HeadParseError!ResponseHead {
        var lines = std.mem.splitScalar(u8, block, '\n');
        const status_line = trimLineEnd(lines.next() orelse return error.MalformedHead);

        // "HTTP/1.x <3-digit> [reason]"
        if (status_line.len < 12) return error.MalformedHead;
        if (!std.mem.startsWith(u8, status_line, "HTTP/")) return error.MalformedHead;
        if (status_line[5] != '1' or status_line[6] != '.') return error.UnsupportedVersion;
        const minor = status_line[7];
        if (minor != '0' and minor != '1') return error.UnsupportedVersion;
        if (status_line[8] != ' ') return error.MalformedHead;
        var status: u16 = 0;
        for (status_line[9..12]) |c| {
            if (c < '0' or c > '9') return error.MalformedHead;
            status = status * 10 + (c - '0');
        }
        var reason: []const u8 = "";
        if (status_line.len > 12) {
            if (status_line[12] != ' ') return error.MalformedHead;
            reason = status_line[13..];
        }

        var head: ResponseHead = .{
            .status = status,
            .reason = reason,
            .http1_0 = minor == '0',
            .header_block = block[@min(block.len, lines.index orelse block.len)..],
        };

        while (lines.next()) |raw| {
            const line = trimLineEnd(raw);
            if (line.len == 0) continue; // tolerate a trailing empty split
            const entry = try parseHeaderLine(line);

            if (std.ascii.eqlIgnoreCase(entry.name, "content-length")) {
                try latchContentLength(&head.content_length, entry.value);
            } else if (std.ascii.eqlIgnoreCase(entry.name, "transfer-encoding")) {
                // As `RequestHead.parse`: the sole token, on the only line.
                head.chunked = !head.has_transfer_encoding and
                    std.ascii.eqlIgnoreCase(entry.value, "chunked");
                head.has_transfer_encoding = true;
            } else if (std.ascii.eqlIgnoreCase(entry.name, "connection")) {
                if (tokenListContains(entry.value, "close")) head.connection_close = true;
                if (tokenListContains(entry.value, "keep-alive")) head.connection_keep_alive = true;
            }
        }

        // Chunked wins over Content-Length (RFC 7230 §3.3.3).
        if (head.chunked) head.content_length = null;
        return head;
    }

    /// First value of header `name` (case-insensitive), or null.
    pub fn header(h: *const ResponseHead, name: []const u8) ?[]const u8 {
        return findHeader(h.header_block, name);
    }

    pub const Iterator = HeaderIterator;

    /// Iterate all header name/value pairs in wire order.
    pub fn iterate(h: *const ResponseHead) HeaderIterator {
        return iterateHeaderBlock(h.header_block);
    }
};

/// True when the comma-separated `list` contains `token` (case-insensitive,
/// optional whitespace) — e.g. `Connection: keep-alive, close`.
pub fn tokenListContains(list: []const u8, token: []const u8) bool {
    var it = std.mem.splitScalar(u8, list, ',');
    while (it.next()) |t| {
        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, t, " \t"), token)) return true;
    }
    return false;
}

// ── request head parsing ────────────────────────────────────────────────────

/// A parsed request head (server side). All slices point into the head block
/// passed to `parse` — keep that buffer alive as long as the head is used.
/// Purely syntactic: semantic rejections (missing Host on 1.1, unsupported
/// Transfer-Encoding, unknown method) are the server's call.
pub const RequestHead = struct {
    /// The method token as sent, e.g. "GET" (validated: non-empty, tchars).
    method: []const u8,
    /// The raw request-target, e.g. "/path?q=1" (validated: non-empty, no
    /// whitespace/control bytes; form not interpreted here).
    target: []const u8,
    /// True for `HTTP/1.0` (no persistent connection unless keep-alive).
    http1_0: bool,
    /// True when the request came over HTTP/2 (`http1_0` is then false);
    /// set by the h2 server, never by the h1 parser.
    http2: bool = false,
    /// Raw header lines (request line excluded), for `header`/`iterate`.
    header_block: []const u8,
    /// The `Host` header value; null if absent (required by HTTP/1.1).
    host: ?[]const u8 = null,
    /// Parsed `Content-Length`, null if absent or overridden by chunked.
    content_length: ?u64 = null,
    /// A `Content-Length` header was present at all (kept even when
    /// `chunked` nulls `content_length`, so the server can reject a message
    /// carrying both framings — the classic CL.TE smuggling vector).
    has_content_length: bool = false,
    /// `Transfer-Encoding` includes `chunked`.
    chunked: bool = false,
    /// A `Transfer-Encoding` header is present at all. When set without
    /// `chunked` the body cannot be framed — reject the request.
    has_transfer_encoding: bool = false,
    /// `Connection: close` was sent.
    connection_close: bool = false,
    /// `Connection: keep-alive` was sent (HTTP/1.0 opt-in).
    connection_keep_alive: bool = false,
    /// `Expect: 100-continue` was sent.
    expect_continue: bool = false,
    /// HTTP/2 and HTTP/3, which have no `Transfer-Encoding` to say it: a body
    /// follows, or may follow, and no length was declared. Set by the server.
    undeclared_body: bool = false,

    pub const BodyLength = union(enum) {
        /// No body, or an empty one.
        none,
        known: u64,
        /// It ends where it ends: chunked, or a stream without a declared length.
        unknown,
    };

    /// What the head says of the body, over any version of HTTP. To be asked in
    /// place of `chunked` and `content_length`, which cannot tell a body of
    /// unknown length from none over HTTP/2 and HTTP/3.
    pub fn bodyLength(h: *const RequestHead) BodyLength {
        if (h.chunked or h.undeclared_body) return .unknown;
        const n = h.content_length orelse return .none;
        return if (n == 0) .none else .{ .known = n };
    }

    /// Parse a raw head block as produced by `readHead`. Strict about line
    /// endings: every line MUST be CRLF-terminated — a bare LF is rejected as
    /// `error.MalformedHead` (RFC 9112 §2.2, request-smuggling hardening; see
    /// `stripCrlf`). Strict about syntax too — same header rules as
    /// `ResponseHead.parse`, plus: single Host only, method must be a token.
    pub fn parse(block: []const u8) HeadParseError!RequestHead {
        var lines = std.mem.splitScalar(u8, block, '\n');
        const request_line = try stripCrlf(lines.next() orelse return error.MalformedHead);

        // "METHOD SP request-target SP HTTP/1.x"
        const sp1 = std.mem.findScalar(u8, request_line, ' ') orelse return error.MalformedHead;
        const sp2 = std.mem.findScalarLast(u8, request_line, ' ').?;
        if (sp2 <= sp1) return error.MalformedHead; // fewer than two spaces
        const method = request_line[0..sp1];
        const target = request_line[sp1 + 1 .. sp2];
        const version = request_line[sp2 + 1 ..];

        if (!isToken(method)) return error.MalformedHead;
        // A request-target is a URI reference, and a URI is ASCII (RFC 3986
        // §2): a raw byte >= 0x80 in it is a client that did not
        // percent-encode, and routing on it would route on the bytes of
        // whichever encoding it happened to use.
        if (!isValidRequestTarget(target)) return error.MalformedHead;
        if (version.len != 8 or !std.mem.startsWith(u8, version, "HTTP/"))
            return error.MalformedHead;
        if (version[5] != '1' or version[6] != '.') return error.UnsupportedVersion;
        const minor = version[7];
        if (minor != '0' and minor != '1') return error.UnsupportedVersion;

        var head: RequestHead = .{
            .method = method,
            .target = target,
            .http1_0 = minor == '0',
            .header_block = block[@min(block.len, lines.index orelse block.len)..],
        };

        while (lines.next()) |raw| {
            if (raw.len == 0) continue; // trailing empty split after the final CRLF
            const line = try stripCrlf(raw); // bare-LF terminator → MalformedHead
            if (line.len == 0) continue; // tolerate a stray blank CRLF line
            const entry = try parseHeaderLine(line);

            // Length first: every framing-relevant name has a distinct
            // length, so the typical uninteresting header pays one integer
            // compare here instead of five case-insensitive scans.
            switch (entry.name.len) {
                "content-length".len => if (std.ascii.eqlIgnoreCase(entry.name, "content-length")) {
                    head.has_content_length = true;
                    try latchContentLength(&head.content_length, entry.value);
                },
                "transfer-encoding".len => if (std.ascii.eqlIgnoreCase(entry.name, "transfer-encoding")) {
                    // RFC 9112 §6.1: when `chunked` is present it MUST be the
                    // final transfer-coding; this server supports no other
                    // coding, so the only accepted value is the single token
                    // "chunked". Merely *containing* chunked (e.g.
                    // "chunked, gzip", or the "chunked, chunked" double-chunk
                    // vector) is a TE.TE request-smuggling primitive — leaving
                    // `chunked` false here routes it through the
                    // `has_transfer_encoding and !chunked` → 400 gate below.
                    //
                    // A SECOND field line continues the same list (RFC 9110
                    // §5.3): `gzip` + `chunked` on two lines IS "gzip,
                    // chunked", and a proxy that combines them reads it so.
                    // Judging each line alone accepted it as chunked (Go
                    // oracle, 2026-10-05), so any second line refuses.
                    head.chunked = !head.has_transfer_encoding and
                        std.ascii.eqlIgnoreCase(entry.value, "chunked");
                    head.has_transfer_encoding = true;
                },
                "connection".len => if (std.ascii.eqlIgnoreCase(entry.name, "connection")) {
                    if (tokenListContains(entry.value, "close")) head.connection_close = true;
                    if (tokenListContains(entry.value, "keep-alive")) head.connection_keep_alive = true;
                },
                "host".len => if (std.ascii.eqlIgnoreCase(entry.name, "host")) {
                    if (head.host != null) return error.MalformedHead; // request smuggling
                    if (!isValidHost(entry.value)) return error.MalformedHead;
                    head.host = entry.value;
                },
                "expect".len => if (std.ascii.eqlIgnoreCase(entry.name, "expect")) {
                    if (std.ascii.eqlIgnoreCase(entry.value, "100-continue")) head.expect_continue = true;
                },
                else => {},
            }
        }

        // Chunked wins over Content-Length (RFC 7230 §3.3.3).
        if (head.chunked) head.content_length = null;
        return head;
    }

    /// First value of header `name` (case-insensitive), or null.
    pub fn header(h: *const RequestHead, name: []const u8) ?[]const u8 {
        return findHeader(h.header_block, name);
    }

    /// Iterate all header name/value pairs in wire order.
    pub fn iterate(h: *const RequestHead) HeaderIterator {
        return iterateHeaderBlock(h.header_block);
    }
};

/// A `Sec-WebSocket-Key` as RFC 6455 §4.2.1 has it: 16 octets in base64.
// secret-api-ok: a handshake header the client sends in the open.
pub fn isWebSocketKey(key: []const u8) bool {
    if (key.len != 24) return false;
    // 24 characters without `==` are 17 or 18 octets, more than `out` takes, and
    // `decode` does not look. The key is from the peer.
    const decoder = std.base64.standard.Decoder;
    if ((decoder.calcSizeForSlice(key) catch return false) != 16) return false;
    var out: [16]u8 = undefined;
    decoder.decode(&out, key) catch return false;
    return true;
}

/// RFC 7230 token characters (method names, header names).
pub fn isTchar(c: u8) bool {
    return switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9' => true,
        '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

// ── chunked transfer-coding decoder ─────────────────────────────────────────

/// Streaming decoder for `Transfer-Encoding: chunked` response bodies,
/// exposed as a `std.Io.Reader` (`.reader`). On protocol violation or a
/// truncated stream it returns `error.ReadFailed` and records the cause in
/// `fail_reason`.
///
/// Trailer fields (RFC 7230 §4.1.2) are consumed and — by default —
/// discarded. Construct with `initCapturingTrailers` to instead capture the
/// trailer section into a caller buffer, readable via `trailers` / `trailer`
/// / `iterateTrailers` once the reader has reached end-of-stream (the whole
/// body has been consumed). A trailer section larger than the buffer is
/// truncated (the overflow is still drained off the wire), flagged by
/// `trailers_overflow`.
///
/// Not movable after `reader` has been handed out (the interface points back
/// into this struct).
pub const ChunkedReader = struct {
    in: *Reader,
    reader: Reader,
    state: State,
    fail_reason: ?FailReason = null,
    /// A read of `in` failed (a time limit, a canceled task) when octets of a
    /// framing line had been taken from it. They are gone, so this reader has
    /// lost its place for good: every later read is `error.ReadFailed`, and
    /// what follows on `in` must not be read as a message. No `fail_reason`,
    /// as the body is not what is wrong. A read that fails between two lines
    /// or within a chunk's data loses nothing, and may be repeated.
    line_cut: bool = false,
    /// Optional trailer-capture buffer; empty (the default) discards
    /// trailers as before. Holds trailer lines as a raw header block
    /// (CRLF-terminated, `HeaderIterator`-parseable).
    trailer_buf: []u8 = &.{},
    trailer_len: usize = 0,
    /// The trailer section did not fit `trailer_buf`; excess lines were
    /// dropped (still consumed off the wire).
    trailers_overflow: bool = false,
    /// Scratch for the chunk-header line, which is the only line this decoder
    /// has to read the bytes of. Sized past the longest one that can be
    /// meaningful: a chunk size is at most 16 hex digits, so everything the
    /// parse depends on is in the first 17 bytes.
    line_buf: [32]u8 = undefined,
    /// Total wire bytes spent on the trailer section so far (every line,
    /// captured or dropped — see `raw_len`). Checked against
    /// `max_trailer_bytes` on every trailer line.
    trailer_bytes_seen: u64 = 0,
    /// Cap on the trailer section's total wire bytes — length of any one
    /// line AND the number of lines, since each costs at least the 2 bytes
    /// of its CRLF (A1 http F5). Unlike `trailer_buf`, this is enforced even
    /// when trailers are not being captured at all (`trailer_buf.len == 0`,
    /// the default): before this field existed, a discarded trailer section
    /// had literally nothing bounding it but the connection's read timeout —
    /// `max_body_bytes` on the body proper does not apply, because trailer
    /// bytes are consumed inside this decoder's own read loop and never
    /// cross the `Reader` interface `RequestBody.Capped` counts against.
    max_trailer_bytes: u64 = default_max_trailer_bytes,

    /// 32 KiB: generous for real trailers (a checksum, a signature, a
    /// handful of `Trailer`-advertised fields) and small next to any body
    /// cap worth having, so it changes nothing for a well-behaved peer while
    /// giving an attacker a bounded amount of free parsing instead of an
    /// unbounded one.
    pub const default_max_trailer_bytes: u64 = 32 * 1024;

    pub const FailReason = enum { malformed_chunk, truncated_body, trailer_too_large };

    const State = union(enum) {
        chunk_header,
        body: u64,
        body_crlf,
        trailers,
        done,
    };

    pub fn init(in: *Reader, buffer: []u8) ChunkedReader {
        return .{
            .in = in,
            .state = .chunk_header,
            .reader = .{
                .vtable = &.{ .stream = streamFn },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    /// Like `init`, but capture the incoming trailer section into
    /// `trailer_buf` instead of discarding it (see the type doc). Pass an
    /// empty `trailer_buf` to disable capture (equivalent to `init`).
    pub fn initCapturingTrailers(in: *Reader, buffer: []u8, trailer_buf: []u8) ChunkedReader {
        var cr = init(in, buffer);
        cr.trailer_buf = trailer_buf;
        return cr;
    }

    /// The captured trailer section as a raw header block (empty unless
    /// constructed with `initCapturingTrailers` and the body was fully
    /// read). Parse with `iterateTrailers`/`trailer`.
    pub fn trailers(c: *const ChunkedReader) []const u8 {
        return c.trailer_buf[0..c.trailer_len];
    }

    /// First captured trailer field `name` (case-insensitive), or null.
    pub fn trailer(c: *const ChunkedReader, name: []const u8) ?[]const u8 {
        return findHeader(c.trailers(), name);
    }

    /// Iterate the captured trailer fields in wire order.
    pub fn iterateTrailers(c: *const ChunkedReader) HeaderIterator {
        return iterateHeaderBlock(c.trailers());
    }

    fn streamFn(r: *Reader, w: *Writer, limit: Limit) Reader.StreamError!usize {
        const c: *ChunkedReader = @alignCast(@fieldParentPtr("reader", r));
        // A failure is final. `fail` leaves `state` where the bad line was
        // found, and `std.Io.Reader` latches nothing, so without this a
        // second read -- the server's post-response drain after a handler
        // `try`-propagated the error into a 500 -- resumed parsing right
        // after the refused line: `40 \r\n0\r\n\r\nGET /x ...` failed at
        // `40 `, then decoded `0` as the last chunk and served the bytes
        // behind it as a pipelined request that a front end reading `40 `
        // as a 64-octet chunk never saw (audit 2026-10-19, O1-1).
        // `line_cut` is the same with a line that was never seen whole: `4` of
        // `40\r\n` taken by a read that was then canceled, and `0\r\n` read
        // for the last chunk.
        if (c.fail_reason != null or c.line_cut) return error.ReadFailed;
        while (true) {
            switch (c.state) {
                .done => return error.EndOfStream,
                .chunk_header => {
                    // Overflow here cannot change the verdict either way: a
                    // chunk size is at most 16 hex digits, so a ';' that ends
                    // a valid size sits at index 16 or less -- well inside
                    // `line_buf` -- and a line long enough to overflow it
                    // already fails the size-length check below. Rejecting
                    // it directly just skips the detour.
                    const raw_line = try c.takeLineRaw(&c.line_buf);
                    if (raw_line.overflow) return c.fail(.malformed_chunk);
                    // RFC 9112 §4.1's chunk grammar is `chunk-size CRLF`, and
                    // this decoder does not take the §2.2 leniency for a bare
                    // LF here any more than `RequestHead.parse` does for a
                    // header line (A1 http F4): `"5\nhello\n0\n\n"` used to
                    // decode clean because `trimLineEnd` strips a trailing
                    // `\n` with or without a preceding `\r`. A line that does
                    // not end in exactly `\r\n` is malformed.
                    const raw = raw_line.bytes;
                    if (raw.len < 2 or raw[raw.len - 2] != '\r' or raw[raw.len - 1] != '\n')
                        return c.fail(.malformed_chunk);
                    const line = raw[0 .. raw.len - 2];
                    // "<hex-size>[;extensions]": the size is the run of hex
                    // digits, and what follows it must be RFC 9112 §7.1.1's
                    // chunk-ext exactly. Extensions are still ignored, but
                    // no longer unread: anything after a ';' used to pass,
                    // so a bare CR, a control byte or an unterminated
                    // quoted-string reached no verdict here while a parser
                    // in front of this one could read the same line
                    // differently -- the disagreement chunked smuggling is
                    // built on.
                    const size_len = for (line, 0..) |ch, i| {
                        if (!std.ascii.isHex(ch)) break i;
                    } else line.len;
                    const size_text = line[0..size_len];
                    if (size_text.len == 0 or size_text.len > 16) return c.fail(.malformed_chunk);
                    if (!isChunkExt(line[size_len..])) return c.fail(.malformed_chunk);
                    var size: u64 = 0;
                    for (size_text) |ch| {
                        const d = std.fmt.charToDigit(ch, 16) catch return c.fail(.malformed_chunk);
                        size = (size << 4) | d;
                    }
                    c.state = if (size == 0) .trailers else .{ .body = size };
                },
                .body => |remaining| {
                    // A zero limit moves nothing; `in.stream` would answer it
                    // with EndOfStream (a fixed source: a false truncation)
                    // or 0 (a socket: the loop below spun forever).
                    if (limit == .nothing) return 0;
                    const n = streamBuffered(c.in, w, limit.min(.limited64(remaining))) catch |err| switch (err) {
                        error.EndOfStream => return c.fail(.truncated_body),
                        error.ReadFailed, error.WriteFailed => |e| return e,
                    };
                    const left = remaining - n;
                    c.state = if (left == 0) .body_crlf else .{ .body = left };
                    // Returned even when 0 (nothing moved): looping here
                    // instead spun on a source that answers a read with 0
                    // (audit 2026-10-25 L1).
                    return n;
                },
                .body_crlf => {
                    // Nothing is wanted of this line but that it be empty, so
                    // it is read into no buffer at all.
                    if (!(try c.takeLineRaw(c.line_buf[0..0])).blank) return c.fail(.malformed_chunk);
                    c.state = .chunk_header;
                },
                .trailers => {
                    // Consume trailer fields up to the blank line; capture
                    // them (with their CRLF, so the block parses like a head)
                    // when a buffer was provided, else just discard. Read
                    // straight into the capture buffer rather than into a
                    // line buffer and out again -- which also means a trailer
                    // line is bounded by the space left in it and not by the
                    // reader's buffer.
                    // Read into the capture buffer when there is one, else into
                    // the scratch that holds a chunk-header line: either way the
                    // line's first bytes are here to be judged (`validTrailerStart`).
                    const dest = if (c.trailer_buf.len != 0) c.trailer_buf[c.trailer_len..] else c.line_buf[0..];
                    const line = try c.takeLineRaw(dest);
                    // A1 http F5: `max_body_bytes` never saw these bytes —
                    // they never cross `Capped`'s outer `Reader` interface,
                    // they are consumed right here — so neither one oversize
                    // line nor an unbounded NUMBER of small ones cost
                    // anything before this. `raw_len` (not `bytes.len`)
                    // counts a dropped-for-overflow line's full wire cost
                    // too, so a discarding caller (`trailer_buf.len == 0`,
                    // the common case) is bounded exactly like a capturing
                    // one.
                    c.trailer_bytes_seen += line.raw_len;
                    if (c.trailer_bytes_seen > c.max_trailer_bytes) return c.fail(.trailer_too_large);
                    // A trailer field line is `field-line CRLF` (RFC 9112
                    // §7.1.2) like a head line, and `readHead` refuses a bare
                    // LF there. Accepted here, `0\r\nX\n\r\n` ended the body at
                    // the `\r\n` after `X\n`, where a CRLF-only parser is still
                    // inside the trailer section and reads what follows as
                    // more trailer lines -- a request-smuggling desync (audit
                    // 2026-10-19, O1-2). The blank terminator is never bare
                    // (`blank` wants exactly `\r\n`), so this only sees fields.
                    if (line.bare_lf) return c.fail(.malformed_chunk);
                    // A trailer line is a field line (RFC 9112 §7.1.2): no
                    // obs-fold, a token name and a colon. What a CRLF-only
                    // parser reads as a field and this one skipped as noise
                    // is a desync; hyper and llhttp refuse it as well.
                    if (!line.blank and !validTrailerStart(line.bytes, line.overflow)) return c.fail(.malformed_chunk);
                    if (line.blank) {
                        c.state = .done;
                    } else if (c.trailer_buf.len != 0) {
                        // Excess lines are dropped whole, as before: the
                        // partial bytes are simply not committed.
                        if (line.overflow) c.trailers_overflow = true else c.trailer_len += line.bytes.len;
                    }
                },
            }
        }
    }

    /// Whether the start of a trailer line (`bytes`, as far as it was kept;
    /// `cut`: the rest was dropped) can be a field line: a token, then a colon.
    /// A line cut before a colon shows nothing wrong yet, so it passes.
    fn validTrailerStart(bytes: []const u8, cut: bool) bool {
        for (bytes, 0..) |ch, i| {
            if (tchar_table[ch]) continue;
            return ch == ':' and i > 0;
        }
        return cut or bytes.len == 0;
    }

    /// One line into `dest`, with this decoder's failure vocabulary.
    fn takeLineRaw(c: *ChunkedReader, dest: []u8) Reader.StreamError!Line {
        return takeLineInto(c.in, dest) catch |err| switch (err) {
            error.ReadFailed => error.ReadFailed,
            error.LineCut => {
                c.line_cut = true;
                return error.ReadFailed;
            },
            error.EndOfStream => c.fail(.truncated_body),
        };
    }

    fn fail(c: *ChunkedReader, reason: FailReason) error{ReadFailed} {
        c.fail_reason = reason;
        return error.ReadFailed;
    }
};

/// Is `ext` a chunk-ext (RFC 9112 §7.1.1), possibly empty?
///
///     chunk-ext     = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
///     chunk-ext-name = token
///     chunk-ext-val  = token / quoted-string
///
/// BWS is accepted wherever the grammar allows it, before the first `;`
/// too (`5 ;a`, RFC 9110 §5.6.3); whitespace alone after the size, or
/// whitespace that ends the line, is no extension and is refused.
fn isChunkExt(ext: []const u8) bool {
    // `chunk-ext = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )`
    // (RFC 9112 §7.1.1): whitespace may precede the first ';' too, but a size
    // followed by whitespace alone is no extension.
    var i: usize = 0;
    while (i < ext.len) {
        i = skipBws(ext, i);
        if (i == ext.len or ext[i] != ';') return false;
        i = skipToken(ext, skipBws(ext, i + 1)) orelse return false;
        const eq = skipBws(ext, i);
        if (eq < ext.len and ext[eq] == '=') {
            const v = skipBws(ext, eq + 1);
            i = if (v < ext.len and ext[v] == '"')
                skipQuotedString(ext, v) orelse return false
            else
                skipToken(ext, v) orelse return false;
        }
    }
    return true;
}

fn skipBws(s: []const u8, start: usize) usize {
    var i = start;
    while (i < s.len and (s[i] == ' ' or s[i] == '\t')) i += 1;
    return i;
}

/// The index past the token at `start`, or null when none starts there.
fn skipToken(s: []const u8, start: usize) ?usize {
    var i = start;
    while (i < s.len and isTchar(s[i])) i += 1;
    return if (i == start) null else i;
}

/// The index past the quoted-string (RFC 9110 §5.6.4) opening at `start`, or
/// null when it is malformed or never closed.
fn skipQuotedString(s: []const u8, start: usize) ?usize {
    var i = start + 1;
    while (i < s.len) : (i += 1) {
        switch (s[i]) {
            '"' => return i + 1,
            // quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text )
            '\\' => {
                i += 1;
                if (i == s.len or !isQuotedPairChar(s[i])) return null;
            },
            // qdtext = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text
            '\t', ' ', 0x21, 0x23...0x5b, 0x5d...0x7e, 0x80...0xff => {},
            else => return null,
        }
    }
    return null;
}

fn isQuotedPairChar(ch: u8) bool {
    return switch (ch) {
        '\t', ' ', 0x21...0x7e, 0x80...0xff => true,
        else => false,
    };
}

// ── body reads through the connection's buffer ──────────────────────────────

/// `in.stream(w, limit)` for a body reader over the connection reader `in`.
/// `Reader.stream` hands a request straight to `in`'s vtable whenever `in`
/// holds nothing buffered, so a handler reading a body in small slices made
/// one `recv` of that slice's size per call (Zig 0.17: once a reader's
/// buffer is filled to its end, `defaultReadVec` streams every small
/// `readSlice*` directly). A request smaller than `in`'s buffer refills that
/// buffer first and is served from it.
fn streamBuffered(in: *Reader, w: *Writer, limit: Limit) Reader.StreamError!usize {
    if (in.bufferedLen() == 0 and limit.minInt(w.buffer.len - w.end) < in.buffer.len) {
        in.fillMore() catch |err| switch (err) {
            error.EndOfStream => return error.EndOfStream,
            error.ReadFailed => return error.ReadFailed,
        };
    }
    return in.stream(w, limit);
}

// ── Content-Length bounded reader ───────────────────────────────────────────

/// Body reader for a `Content-Length: n` response: yields exactly `n` bytes
/// then end-of-stream. If the peer closes early, returns `error.ReadFailed`
/// with `truncated` set (a plain `Reader.Limited` cannot detect truncation).
///
/// Not movable after `reader` has been handed out.
pub const ContentLengthReader = struct {
    in: *Reader,
    remaining: u64,
    reader: Reader,
    truncated: bool = false,

    pub fn init(in: *Reader, content_length: u64, buffer: []u8) ContentLengthReader {
        return .{
            .in = in,
            .remaining = content_length,
            .reader = .{
                .vtable = &.{ .stream = streamFn },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn streamFn(r: *Reader, w: *Writer, limit: Limit) Reader.StreamError!usize {
        const c: *ContentLengthReader = @alignCast(@fieldParentPtr("reader", r));
        if (c.remaining == 0) return error.EndOfStream;
        const n = streamBuffered(c.in, w, limit.min(.limited64(c.remaining))) catch |err| switch (err) {
            error.EndOfStream => {
                c.truncated = true;
                return error.ReadFailed;
            },
            error.ReadFailed, error.WriteFailed => |e| return e,
        };
        c.remaining -= n;
        return n;
    }
};

// ── chunked transfer-coding encoder ─────────────────────────────────────────

/// Streaming encoder for `Transfer-Encoding: chunked` request bodies,
/// exposed as a `std.Io.Writer` (`.writer`). Each drain of the internal
/// buffer emits one chunk; call `finish` to write the terminating 0-chunk
/// (the underlying writer still needs a flush afterwards).
///
/// Not movable after `writer` has been handed out.
pub const ChunkedWriter = struct {
    out: *Writer,
    writer: Writer,
    /// Payload octets framed so far — chunk data only, no size lines or
    /// CRLFs: what an access log's `%b` counts for a chunked body.
    payload_len: u64 = 0,

    /// `error.EmptyBuffer` when `buffer` is empty (a writer needs room for
    /// at least one octet to frame a chunk).
    pub fn init(out: *Writer, buffer: []u8) error{EmptyBuffer}!ChunkedWriter {
        if (buffer.len == 0) return error.EmptyBuffer;
        return .{
            .out = out,
            .writer = .{
                .vtable = &.{ .drain = drainFn },
                .buffer = buffer,
            },
        };
    }

    fn drainFn(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const c: *ChunkedWriter = @alignCast(@fieldParentPtr("writer", w));
        var total: u64 = w.end;
        for (data[0 .. data.len - 1]) |d| total += d.len;
        total += data[data.len - 1].len * splat;
        // Never emit an empty chunk: "0\r\n" would terminate the body.
        if (total == 0) return 0;

        try c.out.print("{x}\r\n", .{total});
        try c.out.writeAll(w.buffer[0..w.end]);
        var consumed: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try c.out.writeAll(d);
            consumed += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| try c.out.writeAll(last);
        consumed += last.len * splat;
        try c.out.writeAll("\r\n");
        w.end = 0;
        c.payload_len += total;
        return consumed;
    }

    /// Flush pending data as a final chunk and write the 0-chunk terminator
    /// (no trailers). The underlying writer is not flushed.
    pub fn finish(c: *ChunkedWriter) Writer.Error!void {
        return c.finishWithTrailers(&.{});
    }

    /// `finish` plus a **trailer section** (RFC 9112 §7.1.2). Wire order is
    /// load-bearing and is the whole point of this function: the last-chunk
    /// line `0\r\n` comes FIRST, then the trailer fields as ordinary
    /// `name: value` CRLF lines, then the blank line that ends the message.
    ///
    ///     0⏎ X-Checksum: deadbeef⏎ X-Rows: 3⏎ ⏎
    ///
    /// Emitting the fields before the `0` line instead turns each of them
    /// into a chunk-size line, which is a hard parse error on every
    /// conformant client (curl fails the transfer with exit 56) — an
    /// ordering mistake here is not a cosmetic one.
    ///
    /// Field names/values are written verbatim; the caller is responsible
    /// for validating them (see `Server.ResponseWriter.setTrailer`, which
    /// rejects both malformed and RFC 9110 §6.5.1-forbidden fields). With
    /// an empty `trailers` the bytes are exactly `finish`'s `0\r\n\r\n`.
    /// The underlying writer is not flushed.
    pub fn finishWithTrailers(c: *ChunkedWriter, trailers: []const HeaderEntry) Writer.Error!void {
        try c.writer.flush();
        try c.out.writeAll("0\r\n");
        for (trailers) |t| try c.out.print("{s}: {s}\r\n", .{ t.name, t.value });
        try c.out.writeAll("\r\n");
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// Test reader that hands out its source one byte per stream call —
/// exercises the decoders' split-read handling.
const Trickle = struct {
    src: []const u8,
    pos: usize = 0,
    reader: Reader,

    fn init(src: []const u8, buffer: []u8) Trickle {
        return .{ .src = src, .reader = .{
            .vtable = &.{ .stream = streamFn },
            .buffer = buffer,
            .seek = 0,
            .end = 0,
        } };
    }

    fn streamFn(r: *Reader, w: *Writer, limit: Limit) Reader.StreamError!usize {
        const t: *Trickle = @alignCast(@fieldParentPtr("reader", r));
        if (t.pos == t.src.len) return error.EndOfStream;
        const n = limit.minInt(1);
        if (n == 0) return 0;
        try w.writeAll(t.src[t.pos..][0..1]);
        t.pos += 1;
        return 1;
    }
};

/// A connection reader with only `stream` in its vtable that counts its
/// stream calls — each one stands for a `recv`.
const CountedSource = struct {
    src: []const u8,
    pos: usize = 0,
    calls: usize = 0,
    reader: Reader,

    fn init(src: []const u8, buffer: []u8) CountedSource {
        return .{ .src = src, .reader = .{
            .vtable = &.{ .stream = streamFn },
            .buffer = buffer,
            .seek = 0,
            .end = 0,
        } };
    }

    fn streamFn(r: *Reader, w: *Writer, limit: Limit) Reader.StreamError!usize {
        const s: *CountedSource = @alignCast(@fieldParentPtr("reader", r));
        s.calls += 1;
        if (s.pos == s.src.len) return error.EndOfStream;
        const n = try w.write(s.src[s.pos..][0..limit.minInt(s.src.len - s.pos)]);
        s.pos += n;
        return n;
    }
};

/// Reads `body` in 8-octet slices and checks it; the source must have been
/// asked at most once per 256 octets (its buffer) plus the end.
fn expectFewRecvs(body: *Reader, src: *CountedSource, want: []const u8) !void {
    var got: [8]u8 = undefined;
    var off: usize = 0;
    while (off < want.len) : (off += got.len) {
        try body.readSliceAll(&got);
        try testing.expectEqualSlices(u8, want[off..][0..got.len], &got);
    }
    try testing.expect(src.calls <= src.src.len / 256 + 2);
}

test "ContentLengthReader: small reads are served from the connection's buffer, not one recv each" {
    var want: [4096]u8 = undefined;
    for (&want, 0..) |*b, i| b.* = @truncate(i *% 7);
    var in_buf: [256]u8 = undefined;
    var src: CountedSource = .init(&want, &in_buf);
    var body_buf: [64]u8 = undefined;
    var cl: ContentLengthReader = .init(&src.reader, want.len, &body_buf);
    try expectFewRecvs(&cl.reader, &src, &want);
}

test "ChunkedReader: small reads are served from the connection's buffer, not one recv each" {
    var want: [4096]u8 = undefined;
    for (&want, 0..) |*b, i| b.* = @truncate(i *% 7);
    var wire: [4096 + 32]u8 = undefined;
    const framed = try std.fmt.bufPrint(&wire, "1000\r\n{s}\r\n0\r\n\r\n", .{want[0..]});
    var in_buf: [256]u8 = undefined;
    var src: CountedSource = .init(framed, &in_buf);
    // Unbuffered, as `Server.RequestBody.Capped` builds it.
    var ch: ChunkedReader = .init(&src.reader, &.{});
    try expectFewRecvs(&ch.reader, &src, &want);
}

/// A reader that hands out its input a record at a time and **cannot join two
/// of them** — the shape of a TLS record reader or a frame reader, where the
/// buffer is not storage the reader owns but an alias onto whatever arrived.
///
/// This is the reader the incremental line reading exists for, and it is
/// written to refuse rather than to be slow: a caller asking for more
/// contiguous bytes than the current record holds gets `ReadFailed`, exactly
/// as the real one does.
const RecordSource = struct {
    data: []const u8,
    chunk: usize,
    pos: usize = 0,
    reader: Reader,

    fn init(data: []const u8, chunk: usize) RecordSource {
        return .{
            .data = data,
            .chunk = chunk,
            .reader = .{
                .vtable = &.{ .stream = streamFn, .readVec = readVec, .rebase = rebase },
                .buffer = &.{},
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn pull(s: *RecordSource, r: *Reader) Reader.Error!void {
        if (s.pos == s.data.len) return error.EndOfStream;
        const n = @min(s.chunk, s.data.len - s.pos);
        r.buffer = @constCast(s.data[s.pos..][0..n]);
        r.seek = 0;
        r.end = n;
        s.pos += n;
    }

    fn readVec(r: *Reader, data: [][]u8) Reader.Error!usize {
        const s: *RecordSource = @alignCast(@fieldParentPtr("reader", r));
        if (r.seek != r.end) return error.ReadFailed; // asked to span two records
        _ = data;
        try s.pull(r);
        return 0;
    }

    fn rebase(r: *Reader, capacity: usize) Reader.RebaseError!void {
        _ = capacity;
        if (r.seek == r.end) {
            r.buffer = r.buffer[0..0];
            r.seek = 0;
            r.end = 0;
            return;
        }
        return error.ReadFailed; // asked to span two records
    }

    fn streamFn(r: *Reader, w: *Writer, limit: Limit) Reader.StreamError!usize {
        const s: *RecordSource = @alignCast(@fieldParentPtr("reader", r));
        if (r.seek == r.end) try s.pull(r);
        const available = r.buffer[r.seek..r.end];
        const n = limit.minInt(available.len);
        if (n == 0) return 0;
        try w.writeAll(available[0..n]);
        r.seek += n;
        return n;
    }
};

const split_request =
    "GET /suggest?q=abcde HTTP/1.1\r\n" ++
    "Host: api.example.com\r\n" ++
    "User-Agent: something-long-enough-to-straddle\r\n" ++
    "Accept: */*\r\n" ++
    "\r\nBODY";

test "readHead reads a head no record of which holds a whole line" {
    // Three bytes a record: every line of the request above spans several,
    // and the blank terminator can land split across two.
    var src: RecordSource = .init(split_request, 3);
    var buf: [256]u8 = undefined;
    const head = try readHead(&src.reader, &buf);
    try testing.expectEqualStrings(split_request[0 .. split_request.len - "\r\nBODY".len], head);
    // The body is still there, and still readable a record at a time.
    var out: [4]u8 = undefined;
    var w: Writer = .fixed(&out);
    var got: usize = 0;
    while (got < 4) got += try src.reader.stream(&w, .limited(4 - got));
    try testing.expectEqualStrings("BODY", &out);
}

test "the reader this is for really cannot serve takeDelimiterInclusive" {
    // Without this the test above proves nothing about the mechanism: a
    // reader that quietly joined records would pass it too. `readHead` used
    // to be exactly this call.
    //
    // ⚠ And note *which* error, because it is the whole reason this was worth
    // changing rather than documenting. `peekDelimiterInclusive` gives up as
    // soon as `buffer.len - content_len == 0`, which for a buffer that *is*
    // the record is immediately -- so the answer is `StreamTooLong`, which
    // `readHead` mapped to `HeadTooLarge`. A valid request would have been
    // refused for being too large: a wrong answer, not a slow one.
    var src: RecordSource = .init(split_request, 3);
    try testing.expectError(error.StreamTooLong, src.reader.takeDelimiterInclusive('\n'));
}

test "a head line longer than the buffer is still HeadTooLarge across records" {
    var src: RecordSource = .init(split_request, 3);
    var small: [40]u8 = undefined; // the first line alone is longer
    try testing.expectError(error.HeadTooLarge, readHead(&src.reader, &small));
}

test "a head whose lines exactly fill the buffer still ends" {
    // The blank terminator is two bytes that are never kept, so it must not
    // be charged against `buf`. Pins the `blank`-before-`overflow` order in
    // `readHead`; reverse them and this is HeadTooLarge.
    const lines = "GET / HTTP/1.1\r\nA: 1\r\n";
    var r: Reader = .fixed(lines ++ "\r\n");
    var exact: [lines.len]u8 = undefined;
    try testing.expectEqualStrings(lines, try readHead(&r, &exact));
}

test "a chunked body arrives over records that split every framing line" {
    const wire = "4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-T: v\r\n\r\n";
    var src: RecordSource = .init(wire, 3);
    var body: [64]u8 = undefined;
    var tbuf: [64]u8 = undefined;
    var cr: ChunkedReader = .initCapturingTrailers(&src.reader, &body, &tbuf);
    var out: [64]u8 = undefined;
    var w: Writer = .fixed(&out);
    var n: usize = 0;
    while (cr.reader.stream(&w, .limited(64 - n))) |k| {
        n += k;
    } else |err| switch (err) {
        error.EndOfStream => {},
        else => return err,
    }
    try testing.expectEqualStrings("Wikipedia", out[0..n]);
    try testing.expectEqualStrings("X-T: v\r\n", cr.trailers());
}

test "readHead consumes the blank line and preserves raw lines" {
    var r: Reader = .fixed("HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\nBODY");
    var buf: [256]u8 = undefined;
    const head = try readHead(&r, &buf);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n", head);
    // Body must remain unread on the stream.
    try testing.expectEqualStrings("BODY", try r.take(4));
}

test "readHead refuses a bare-LF line instead of waiting for a CRLF that never comes" {
    // Every line ends in a bare LF, so there is no CRLF terminator anywhere.
    // Before this, `readHead` read straight past all of it looking for one:
    // on a fixed reader that is `ConnectionClosed`, on a live connection it
    // was no answer until a deadline (the web-server consumer conformance `http/400-closes`).
    var buf: [256]u8 = undefined;
    var all_lf: Reader = .fixed("GET /q HTTP/1.1\nHost: x\n\nNEXT");
    try testing.expectError(error.MalformedHead, readHead(&all_lf, &buf));

    // A bare LF where the terminator would be. Handing this block on for
    // the parse to refuse would not do: `ResponseHead.parse` accepts
    // "...\r\n\n", so the error has to come from here.
    var lf_term: Reader = .fixed("HTTP/1.1 200 OK\r\nA: 1\r\n\nBODY");
    try testing.expectError(error.MalformedHead, readHead(&lf_term, &buf));

    // A CRLF split across two reads is not a bare LF: three bytes a record
    // puts this request line's '\r' and '\n' in different records.
    var split: RecordSource = .init("GET /suggest?q=abcde HTTP/1.1\r\n\r\n", 3);
    try testing.expectEqualStrings("GET /suggest?q=abcde HTTP/1.1\r\n", try readHead(&split.reader, &buf));
}

test "readHead errors" {
    var buf: [256]u8 = undefined;

    var eof: Reader = .fixed("HTTP/1.1 200 OK\r\nA: 1\r\n"); // never terminated
    try testing.expectError(error.ConnectionClosed, readHead(&eof, &buf));

    var small_buf: [8]u8 = undefined;
    var big: Reader = .fixed("HTTP/1.1 200 OK\r\n\r\n");
    try testing.expectError(error.HeadTooLarge, readHead(&big, &small_buf));
}

test "ResponseHead.parse: status line variants" {
    const ok = try ResponseHead.parse("HTTP/1.1 200 OK\r\n");
    try testing.expectEqual(@as(u16, 200), ok.status);
    try testing.expectEqualStrings("OK", ok.reason);
    try testing.expect(!ok.http1_0);

    const nored = try ResponseHead.parse("HTTP/1.1 204\r\n"); // no reason phrase
    try testing.expectEqual(@as(u16, 204), nored.status);
    try testing.expectEqualStrings("", nored.reason);

    const old = try ResponseHead.parse("HTTP/1.0 302 Found\r\n");
    try testing.expect(old.http1_0);

    const multiword = try ResponseHead.parse("HTTP/1.1 404 Not Found\r\n");
    try testing.expectEqualStrings("Not Found", multiword.reason);
}

test "ResponseHead.parse: malformed heads never panic" {
    const malformed = [_][]const u8{
        "",
        "\r\n",
        "HTTP/1.1\r\n",
        "HTTP/1.1 20 OK\r\n",
        "HTTP/1.1 2000\r\n", // no space before reason
        "HTTP/1.1 abc\r\n",
        "ICY 200 OK\r\n",
        "HTTP/1.1 200 OK\r\nNoColonHere\r\n",
        "HTTP/1.1 200 OK\r\n: empty-name\r\n",
        "HTTP/1.1 200 OK\r\nBad Name: x\r\n",
        "HTTP/1.1 200 OK\r\nA: 1\r\n folded\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 12x\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n",
        // Content-Length is `1*DIGIT` only (RFC 9110 §8.6) — std.fmt.parseInt
        // would otherwise accept a leading `+`, `_` digit separators, and a
        // signed `-0`.
        "HTTP/1.1 200 OK\r\nContent-Length: +5\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 1_0\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: -0\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: \r\n",
    };
    for (malformed) |m| try testing.expectError(error.MalformedHead, ResponseHead.parse(m));

    try testing.expectError(error.UnsupportedVersion, ResponseHead.parse("HTTP/2.0 200 OK\r\n"));
    try testing.expectError(error.UnsupportedVersion, ResponseHead.parse("HTTP/1.9 200 OK\r\n"));
}

test "ResponseHead.parse: framing headers" {
    const cl = try ResponseHead.parse("HTTP/1.1 200 OK\r\nContent-Length: 42\r\nServer: x\r\n");
    try testing.expectEqual(@as(?u64, 42), cl.content_length);
    try testing.expect(!cl.chunked);

    // Duplicate identical Content-Length is tolerated (RFC 7230 §3.3.2).
    const dup = try ResponseHead.parse("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nContent-Length: 7\r\n");
    try testing.expectEqual(@as(?u64, 7), dup.content_length);

    // Chunked overrides Content-Length; the token match is case-insensitive.
    const te = try ResponseHead.parse("HTTP/1.1 200 OK\r\nContent-Length: 42\r\nTransfer-Encoding: Chunked\r\n");
    try testing.expect(te.chunked and te.has_transfer_encoding);
    try testing.expectEqual(@as(?u64, null), te.content_length);
    // `chunked` not alone, or a second field line: not a framing this module
    // decodes. `has_transfer_encoding` without `chunked` -- `Client` refuses
    // it rather than hand over a body that is still coded.
    for ([_][]const u8{
        "Transfer-Encoding: gzip, Chunked\r\n",
        "Transfer-Encoding: chunked, gzip\r\n",
        "Transfer-Encoding: chunked, chunked\r\n",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: identity\r\n",
    }) |fields| {
        var buf: [256]u8 = undefined;
        const head = try ResponseHead.parse(try std.mem.print(&buf, "HTTP/1.1 200 OK\r\n{s}", .{fields}));
        try testing.expect(head.has_transfer_encoding and !head.chunked);
    }

    const cc = try ResponseHead.parse("HTTP/1.1 200 OK\r\nConnection: keep-alive, Close\r\n");
    try testing.expect(cc.connection_close);
    try testing.expect(cc.connection_keep_alive);

    // HTTP/1.0 default-closes unless it opts into persistence.
    const old_default = try ResponseHead.parse("HTTP/1.0 200 OK\r\n");
    try testing.expect(!old_default.connection_keep_alive);
    const old_ka = try ResponseHead.parse("HTTP/1.0 200 OK\r\nConnection: Keep-Alive\r\n");
    try testing.expect(old_ka.connection_keep_alive);
    try testing.expect(!old_ka.connection_close);
}

test "RequestHead.parse: happy paths" {
    const get = try RequestHead.parse("GET /x/y?q=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n");
    try testing.expectEqualStrings("GET", get.method);
    try testing.expectEqualStrings("/x/y?q=1", get.target);
    try testing.expect(!get.http1_0);
    try testing.expectEqualStrings("example.com", get.host.?);
    try testing.expectEqualStrings("*/*", get.header("accept").?);
    try testing.expectEqual(@as(?u64, null), get.content_length);
    try testing.expect(!get.chunked and !get.connection_close);

    const post = try RequestHead.parse("POST /submit HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\n");
    try testing.expectEqualStrings("POST", post.method);
    try testing.expectEqual(@as(?u64, 11), post.content_length);

    const chunked = try RequestHead.parse("PUT /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n");
    try testing.expect(chunked.chunked);
    try testing.expect(chunked.has_transfer_encoding);
    try testing.expectEqual(@as(?u64, null), chunked.content_length); // chunked wins

    const old = try RequestHead.parse("GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n");
    try testing.expect(old.http1_0);
    try testing.expect(old.connection_keep_alive);
    try testing.expect(old.host == null);

    const star = try RequestHead.parse("OPTIONS * HTTP/1.1\r\nHost: h\r\n");
    try testing.expectEqualStrings("*", star.target);

    const expect_hdr = try RequestHead.parse("POST /u HTTP/1.1\r\nHost: h\r\nExpect: 100-Continue\r\nContent-Length: 1\r\n");
    try testing.expect(expect_hdr.expect_continue);

    const closing = try RequestHead.parse("DELETE /d HTTP/1.1\r\nHost: h\r\nConnection: close\r\n");
    try testing.expect(closing.connection_close);
}

test "RequestHead.parse: malformed heads never panic" {
    const malformed = [_][]const u8{
        "",
        "\r\n",
        "GET\r\n",
        "GET /\r\n", // missing version
        "GET  HTTP/1.1\r\n", // empty target
        " / HTTP/1.1\r\n", // empty method
        "GET / HTTP/1.1 extra\r\n", // junk after version
        "G@T / HTTP/1.1\r\n", // non-token method byte
        "GET / http/1.1\r\n", // lowercase version
        "GET / HTTP/11\r\n", // version too short
        "GET / XTTP/1.1\r\n",
        "GET / HTTP/1.11\r\n", // version too long
        "GET / HTTP/1.1\r\nNoColonHere\r\n",
        "GET / HTTP/1.1\r\n: empty-name\r\n",
        "GET / HTTP/1.1\r\nBad Name: x\r\n",
        "GET / HTTP/1.1\r\nBad[Name: x\r\n", // name is not a token
        "GET / HTTP/1.1\r\nB\xc3\xa4d: x\r\n", // non-ASCII name
        "GET / HTTP/1.1\r\nX: va\x00lue\r\n", // NUL in a value
        "GET / HTTP/1.1\r\nX: va\rlue\r\n", // bare CR in a value
        "GET / HTTP/1.1\r\nX: va\x7flue\r\n", // DEL in a value
        "GET /caf\xc3\xa9 HTTP/1.1\r\n", // non-ASCII target
        "GET /a#f HTTP/1.1\r\n", // a fragment
        "GET / HTTP/1.1\r\nHost: a/b\r\n", // Host with a path
        "GET / HTTP/1.1\r\nHost: u@h\r\n", // Host with userinfo
        "GET / HTTP/1.1\r\nHost: a, b\r\n", // two hosts in one field
        "GET / HTTP/1.1\r\nHost:\r\n", // empty Host on an origin-form request
        "GET / HTTP/1.1\r\nA: 1\r\n folded\r\n",
        "GET / HTTP/1.1\r\nContent-Length: 12x\r\n",
        "GET / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n",
        // Content-Length is `1*DIGIT` only (RFC 9110 §8.6) — std.fmt.parseInt
        // would otherwise accept a leading `+`, `_` digit separators, and a
        // signed `-0`.
        "GET / HTTP/1.1\r\nContent-Length: +5\r\n",
        "GET / HTTP/1.1\r\nContent-Length: 1_0\r\n",
        "GET / HTTP/1.1\r\nContent-Length: -0\r\n",
        "GET / HTTP/1.1\r\nContent-Length: \r\n",
        "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n", // duplicate Host
        "GET / HTTP/1.1\nHost: h\r\n", // bare-LF after the request line
        "GET / HTTP/1.1\r\nHost: h\nAccept: x\r\n", // bare-LF between headers
        "GET / HTTP/1.1\r\nHost: h\n", // bare-LF terminating the last header
    };
    for (malformed) |m| try testing.expectError(error.MalformedHead, RequestHead.parse(m));

    try testing.expectError(error.UnsupportedVersion, RequestHead.parse("GET / HTTP/2.0\r\n"));
    try testing.expectError(error.UnsupportedVersion, RequestHead.parse("GET / HTTP/1.9\r\n"));
    try testing.expectError(error.UnsupportedVersion, RequestHead.parse("PRI * HTTP/2.0\r\n"));
}

test "RequestHead.parse: Content-Length is strict 1*DIGIT (RFC 9110 §8.6)" {
    // A plain digit string still works.
    const plain = try RequestHead.parse("POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n");
    try testing.expectEqual(@as(?u64, 5), plain.content_length);

    // Leading `+`, `_` digit-group separators, and a signed `-0` are all
    // rejected — std.fmt.parseInt would otherwise silently accept them
    // (`+5`→5, `1_0`→10, `-0`→0), diverging from a fronting CDN/LB that
    // forwards the raw bytes strictly.
    try testing.expectError(error.MalformedHead, RequestHead.parse("POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: +5\r\n"));
    try testing.expectError(error.MalformedHead, RequestHead.parse("POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: 1_0\r\n"));
    try testing.expectError(error.MalformedHead, RequestHead.parse("POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: -0\r\n"));
    try testing.expectError(error.MalformedHead, RequestHead.parse("POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: \r\n"));
}

test "RequestHead.parse: Transfer-Encoding must be exactly the single 'chunked' token (RFC 9112 §6.1, TE.TE smuggling)" {
    // Chunked present but not the sole/final coding — "chunked, gzip"
    // (chunked not final), the reversed "gzip, chunked", and the
    // "chunked, chunked" double-chunk smuggling vector — must not be
    // framed as chunked. `parse` stays purely syntactic (no error here);
    // it leaves `chunked` false with `has_transfer_encoding` true, which
    // routes the request through the server's existing
    // `has_transfer_encoding and !chunked` → 400 gate (Server.zig).
    const not_final = try RequestHead.parse("POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked, gzip\r\n");
    try testing.expect(not_final.has_transfer_encoding);
    try testing.expect(!not_final.chunked);

    const double_chunk = try RequestHead.parse("POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked, chunked\r\n");
    try testing.expect(double_chunk.has_transfer_encoding);
    try testing.expect(!double_chunk.chunked);

    const reversed = try RequestHead.parse("POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n");
    try testing.expect(reversed.has_transfer_encoding);
    try testing.expect(!reversed.chunked);

    // The sole token — case-insensitively — still works.
    const sole = try RequestHead.parse("POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n");
    try testing.expect(sole.chunked);
    const sole_case = try RequestHead.parse("POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: CHUNKED\r\n");
    try testing.expect(sole_case.chunked);

    // The same lists split over field lines are the same lists (RFC 9110
    // §5.3), whichever line carries `chunked`.
    for ([_][]const u8{
        "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n",
    }) |fields| {
        var buf: [256]u8 = undefined;
        const block = try std.mem.print(&buf, "POST /u HTTP/1.1\r\nHost: h\r\n{s}", .{fields});
        const split = try RequestHead.parse(block);
        try testing.expect(split.has_transfer_encoding);
        try testing.expect(!split.chunked);
    }
}

test "RequestHead.parse: bare-LF line endings are rejected (RFC 9112 §2.2)" {
    // A bare LF anywhere in the head is a request-smuggling vector (a
    // front-end and back-end can disagree on line framing), so it must be a
    // hard MalformedHead — the serving loop maps that to 400.
    try testing.expectError(error.MalformedHead, RequestHead.parse("GET / HTTP/1.1\nHost: h\r\n"));
    try testing.expectError(error.MalformedHead, RequestHead.parse("GET / HTTP/1.1\r\nHost: h\nAccept: */*\r\n"));
    try testing.expectError(error.MalformedHead, RequestHead.parse("GET / HTTP/1.1\r\nHost: h\n"));
    // A well-formed all-CRLF request is unaffected.
    const ok = try RequestHead.parse("GET / HTTP/1.1\r\nHost: h\r\nAccept: */*\r\n");
    try testing.expectEqualStrings("h", ok.host.?);
    try testing.expectEqualStrings("*/*", ok.header("accept").?);
}

test "RequestHead: duplicate identical Content-Length tolerated" {
    const dup = try RequestHead.parse("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 7\r\nContent-Length: 7\r\n");
    try testing.expectEqual(@as(?u64, 7), dup.content_length);
}

test "RequestHead.iterate walks wire order" {
    const h = try RequestHead.parse("GET / HTTP/1.1\r\nHost: h\r\nX-A: 1\r\nX-B: 2\r\n");
    var it = h.iterate();
    try testing.expectEqualStrings("Host", it.next().?.name);
    try testing.expectEqualStrings("X-A", it.next().?.name);
    try testing.expectEqualStrings("2", it.next().?.value);
    try testing.expect(it.next() == null);
}

test "unfoldObsFold: a continuation joins its field, in place; the status line's CRLF is left alone" {
    var block = "HTTP/1.1 200 OK\r\nX-A: 1\r\n 2\r\n\t3\r\nContent-Length: 2\r\n".*;
    unfoldObsFold(&block);
    const head = try ResponseHead.parse(&block);
    try testing.expectEqualStrings("1   2  \t3", head.header("x-a").?);
    try testing.expectEqual(@as(?u64, 2), head.content_length);
    // A fold that carries a framing field's value is joined before parsing.
    var cl = "HTTP/1.1 200 OK\r\nContent-Length:\r\n 5\r\n".*;
    unfoldObsFold(&cl);
    try testing.expectEqual(@as(?u64, 5), (try ResponseHead.parse(&cl)).content_length);
    // Whitespace before the FIRST field is §2.2's case, not a fold: untouched,
    // and the parse still refuses it.
    var first = "HTTP/1.1 200 OK\r\n X-A: 1\r\n".*;
    unfoldObsFold(&first);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n X-A: 1\r\n", &first);
    try testing.expectError(error.MalformedHead, ResponseHead.parse(&first));
    // Nothing to do: byte-identical.
    var plain = "HTTP/1.1 204 No Content\r\nA: b\r\n".*;
    unfoldObsFold(&plain);
    try testing.expectEqualStrings("HTTP/1.1 204 No Content\r\nA: b\r\n", &plain);
}

test "ResponseHead.header lookup and iteration" {
    const h = try ResponseHead.parse("HTTP/1.1 301 Moved\r\nLocation: /new\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n");
    try testing.expectEqualStrings("/new", h.header("location").?);
    try testing.expectEqualStrings("/new", h.header("LOCATION").?);
    try testing.expectEqualStrings("a=1", h.header("set-cookie").?); // first wins
    try testing.expect(h.header("x-missing") == null);

    var it = h.iterate();
    var count: usize = 0;
    while (it.next()) |_| count += 1;
    try testing.expectEqual(@as(usize, 3), count);
}

fn expectChunkedDecode(wire: []const u8, expected: []const u8) !void {
    // Once from a fully buffered source…
    {
        var src: Reader = .fixed(wire);
        var cbuf: [64]u8 = undefined;
        var cr: ChunkedReader = .init(&src, &cbuf);
        var out: [256]u8 = undefined;
        var w: Writer = .fixed(&out);
        _ = try cr.reader.streamRemaining(&w);
        try testing.expectEqualStrings(expected, w.buffered());
    }
    // …and once with pathological 1-byte reads.
    {
        var tbuf: [64]u8 = undefined;
        var trickle: Trickle = .init(wire, &tbuf);
        var cbuf: [8]u8 = undefined;
        var cr: ChunkedReader = .init(&trickle.reader, &cbuf);
        var out: [256]u8 = undefined;
        var w: Writer = .fixed(&out);
        _ = try cr.reader.streamRemaining(&w);
        try testing.expectEqualStrings(expected, w.buffered());
    }
}

test "ChunkedReader decodes bodies" {
    try expectChunkedDecode("4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\n\r\n", "Wikipedia in\r\n\r\nchunks.");
    try expectChunkedDecode("0\r\n\r\n", ""); // empty body
    try expectChunkedDecode("a\r\n0123456789\r\n0\r\n\r\n", "0123456789"); // lowercase hex
    try expectChunkedDecode("A\r\n0123456789\r\n0\r\n\r\n", "0123456789"); // uppercase hex
    try expectChunkedDecode("3;ext=1;q=\"x\"\r\nabc\r\n0\r\n\r\n", "abc"); // extensions ignored
    try expectChunkedDecode("3\r\nabc\r\n0\r\nX-Trailer: v\r\nX-More: w\r\n\r\n", "abc"); // trailers discarded
}

test "ChunkedReader rejects malformed and truncated input" {
    const cases = [_]struct { wire: []const u8, reason: ChunkedReader.FailReason }{
        .{ .wire = "zz\r\nab\r\n0\r\n\r\n", .reason = .malformed_chunk }, // bad hex
        .{ .wire = "\r\nab\r\n0\r\n\r\n", .reason = .malformed_chunk }, // empty size
        .{ .wire = "3\r\nabcX\r\n0\r\n\r\n", .reason = .malformed_chunk }, // missing chunk CRLF
        .{ .wire = "5\r\nab", .reason = .truncated_body }, // stream ends mid-chunk
        .{ .wire = "3\r\nabc\r\n", .reason = .truncated_body }, // stream ends before 0-chunk
        .{ .wire = "3\r\nabc\r\n0\r\n", .reason = .truncated_body }, // stream ends before trailer end
        // F9 (A1 audit 2026-09-04): RFC 9112 §7.1 MUST — a chunk-size text
        // over 16 hex digits must be rejected before it is folded into the
        // u64 accumulator, or `size = (size << 4) | d` silently overflows
        // instead of erroring. 17 digits, one past the cap; a leading `1`
        // makes the *value* 2^64, which wraps to 0 under `<<`/`|` if the
        // length guard is gone -- so a mutant that removes the guard does
        // not merely mis-decode, it reads the wire as an IMMEDIATE last
        // chunk instead of the (attacker-controlled) huge one it claims to
        // be, which is the actual smuggling shape RFC 9112 §7.1 names.
        .{ .wire = "10000000000000000\r\nDEBUGPROBE\r\n0\r\n\r\n", .reason = .malformed_chunk },
    };
    for (cases) |case| {
        var src: Reader = .fixed(case.wire);
        var cbuf: [64]u8 = undefined;
        var cr: ChunkedReader = .init(&src, &cbuf);
        var out: [256]u8 = undefined;
        var w: Writer = .fixed(&out);
        try testing.expectError(error.ReadFailed, cr.reader.streamRemaining(&w));
        try testing.expectEqual(case.reason, cr.fail_reason.?);
    }
}

test "ChunkedReader: bare LF anywhere in chunk framing is rejected, not silently accepted (A1 http F4)" {
    // RFC 9112 §4.1's grammar is `chunk-size CRLF` / chunk-data `CRLF` /
    // trailer-section `CRLF`, and this decoder does not take the §2.2
    // leniency in any of the three slots, matching `RequestHead.parse`'s
    // own strictness. Audit repro `"5\nhello\n0\n\n"` used to decode clean
    // to "hello" because `trimLineEnd`/the old loose `.blank` accepted a
    // bare LF at every one of these positions.
    const cases = [_]struct { wire: []const u8, reason: ChunkedReader.FailReason }{
        .{ .wire = "5\nhello\r\n0\r\n\r\n", .reason = .malformed_chunk }, // bare LF ends the chunk-size line
        .{ .wire = "5\r\nhello\n0\r\n\r\n", .reason = .malformed_chunk }, // bare LF as the post-chunk-data terminator
        // bare LF offered as the trailer terminator: refused on the spot as a
        // bare-LF trailer line (O1-2; it used to be read on as a trailer
        // line, then `truncated_body` once the wire ran out)
        .{ .wire = "5\r\nhello\r\n0\r\n\n", .reason = .malformed_chunk },
    };
    for (cases) |case| {
        var src: Reader = .fixed(case.wire);
        var cbuf: [64]u8 = undefined;
        var cr: ChunkedReader = .init(&src, &cbuf);
        var out: [256]u8 = undefined;
        var w: Writer = .fixed(&out);
        try testing.expectError(error.ReadFailed, cr.reader.streamRemaining(&w));
        try testing.expectEqual(case.reason, cr.fail_reason.?);
    }
    // All-CRLF control still decodes.
    try expectChunkedDecode("5\r\nhello\r\n0\r\n\r\n", "hello");
}

test "ChunkedReader: a trailer field line ended by a bare LF is refused (O1-2)" {
    // `X\n` then `\r\n`: read leniently the body ends at that `\r\n`, while a
    // CRLF-only parser is still in the trailer section.
    const wires = [_][]const u8{
        "3\r\nabc\r\n0\r\nX: y\n\r\n",
        "3\r\nabc\r\n0\r\nX\n\r\nGET /smuggled HTTP/1.1\r\nHost: t\r\n\r\n",
    };
    for (wires) |wire| {
        for ([_]bool{ false, true }) |capture| {
            var src: Reader = .fixed(wire);
            var cbuf: [64]u8 = undefined;
            var tbuf: [128]u8 = undefined;
            const tb: []u8 = if (capture) &tbuf else tbuf[0..0];
            var cr: ChunkedReader = .initCapturingTrailers(&src, &cbuf, tb);
            var out: [64]u8 = undefined;
            var w: Writer = .fixed(&out);
            try testing.expectError(error.ReadFailed, cr.reader.streamRemaining(&w));
            try testing.expectEqual(ChunkedReader.FailReason.malformed_chunk, cr.fail_reason.?);
        }
    }
    // A CRLF trailer still decodes.
    try expectChunkedDecode("3\r\nabc\r\n0\r\nX: y\r\n\r\n", "abc");
}

test "ChunkedReader: a failure is final, a later read does not resume behind the refused line (O1-1)" {
    // `40 ` is refused (whitespace after the size). A second read used to
    // carry on with the next line, decode `0` as the last chunk and leave the
    // reader positioned on a request a front end saw as chunk data.
    const rest = "0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: t\r\n\r\n";
    var src: Reader = .fixed("40 \r\n" ++ rest);
    var cbuf: [64]u8 = undefined;
    var cr: ChunkedReader = .init(&src, &cbuf);
    var out: [64]u8 = undefined;
    var w: Writer = .fixed(&out);
    try testing.expectError(error.ReadFailed, cr.reader.streamRemaining(&w));
    try testing.expectEqual(ChunkedReader.FailReason.malformed_chunk, cr.fail_reason.?);
    try testing.expectError(error.ReadFailed, cr.reader.streamRemaining(&w));
    try testing.expectError(error.ReadFailed, cr.reader.discard(.limited(16)));
    try testing.expectEqualStrings(rest, src.buffered()); // nothing more consumed
}

test "ChunkedReader: chunk-size at exactly the 16 hex-digit cap still decodes (F9 boundary)" {
    // Positive control for the guard above: 16 digits is the documented
    // ceiling, not one past it, and must not be rejected as collateral.
    try expectChunkedDecode("0000000000000005\r\nabcde\r\n0\r\n\r\n", "abcde");
}

test "ChunkedReader: a chunk extension must be RFC 9112 §7.1.1 chunk-ext, not anything after a ';'" {
    // Before, the text after the first ';' was never read: every one of the
    // rejected lines below decoded clean but `3 ;a`, refused before as now.
    // Each accepted line is one the grammar allows, BWS inside the extension
    // included (RFC 9110 §5.6.3), so the check cannot have been bought by
    // refusing real extensions.
    const accepted = [_][]const u8{
        "3;a\r\nabc\r\n0\r\n\r\n",
        "3;a=b\r\nabc\r\n0\r\n\r\n",
        "3;a;b=c\r\nabc\r\n0\r\n\r\n",
        "3; a = b\r\nabc\r\n0\r\n\r\n",
        "3;a=\"x y\"\r\nabc\r\n0\r\n\r\n",
        "3;a=\"q\\\"d\"\r\nabc\r\n0\r\n\r\n", // quoted-pair
        "3;a=\"\"\r\nabc\r\n0\r\n\r\n", // empty quoted-string
        // BWS before the first ';' (RFC 9112 §7.1.1, June 2022: `*( BWS ";" ...`):
        // hyper takes it, Go and llhttp still read RFC 7230's grammar.
        "3 ;a\r\nabc\r\n0\r\n\r\n",
        "3 \t;a = b ; c\r\nabc\r\n0\r\n\r\n",
    };
    for (accepted) |wire| try expectChunkedDecode(wire, "abc");

    const rejected = [_][]const u8{
        "3;\r\nabc\r\n0\r\n\r\n", // no name
        "3;=b\r\nabc\r\n0\r\n\r\n", // no name before '='
        "3;a=\r\nabc\r\n0\r\n\r\n", // no value after '='
        "3;a\rb\r\nabc\r\n0\r\n\r\n", // bare CR inside the line
        "3;a\x00\r\nabc\r\n0\r\n\r\n", // control byte
        "3;a=\"x\r\nabc\r\n0\r\n\r\n", // quoted-string never closed
        "3;a=\"x\x01\"\r\nabc\r\n0\r\n\r\n", // control byte inside quotes
        "3;a=b c\r\nabc\r\n0\r\n\r\n", // a second word in a token value
        "3 \r\nabc\r\n0\r\n\r\n", // whitespace with no ';' after it
        "3;a \r\nabc\r\n0\r\n\r\n", // whitespace ending the line
        "3,a\r\nabc\r\n0\r\n\r\n", // not ';'
    };
    for (rejected) |wire| {
        var src: Reader = .fixed(wire);
        var cbuf: [64]u8 = undefined;
        var cr: ChunkedReader = .init(&src, &cbuf);
        var out: [256]u8 = undefined;
        var w: Writer = .fixed(&out);
        testing.expectError(error.ReadFailed, cr.reader.streamRemaining(&w)) catch |e| {
            std.debug.print("accepted: {f}\n", .{std.zig.fmtString(wire)});
            return e;
        };
        try testing.expectEqual(ChunkedReader.FailReason.malformed_chunk, cr.fail_reason.?);
    }
}

test "ChunkedReader: a trailer line must be a field line (RFC 9112 §7.1.2, §5.2)" {
    const head = "3\r\nabc\r\n0\r\n";
    const ok = [_][]const u8{
        head ++ "\r\n",
        head ++ "X-T: v\r\n\r\n",
        head ++ "x:\r\n\r\n", // an empty value
        head ++ "A: 1\r\nB: 2\r\n\r\n",
    };
    for (ok) |wire| try expectChunkedDecode(wire, "abc");
    const bad = [_][]const u8{
        head ++ "X T: 1\r\n\r\n", // not a token before the colon
        head ++ "not a header\r\n\r\n", // no colon
        head ++ "X-T: v\r\n w\r\n\r\n", // obs-fold
        head ++ " X-T: v\r\n\r\n", // leading whitespace
        head ++ ": v\r\n\r\n", // no name
        head ++ "\x00: v\r\n\r\n",
    };
    for (bad) |wire| {
        // Discarding the trailers and capturing them must judge alike.
        for ([_]bool{ false, true }) |capture| {
            var src: Reader = .fixed(wire);
            var cbuf: [64]u8 = undefined;
            var tbuf: [64]u8 = undefined;
            var cr: ChunkedReader = if (capture) .initCapturingTrailers(&src, &cbuf, &tbuf) else .init(&src, &cbuf);
            var out: [256]u8 = undefined;
            var w: Writer = .fixed(&out);
            testing.expectError(error.ReadFailed, cr.reader.streamRemaining(&w)) catch |e| {
                std.debug.print("accepted: {f}\n", .{std.zig.fmtString(wire)});
                return e;
            };
        }
    }
}

test "readHead: empty lines before the request-line are skipped (RFC 9112 §2.2)" {
    var buf: [128]u8 = undefined;
    var r: Reader = .fixed("\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n");
    const head = try readHead(&r, &buf);
    try testing.expectEqualStrings("GET / HTTP/1.1\r\nHost: x\r\n", head);
    // Nothing but empty lines is still no head.
    var r2: Reader = .fixed("\r\n\r\n");
    try testing.expectError(error.ConnectionClosed, readHead(&r2, &buf));
    // The skipped lines count against the head limit: a stream of blank lines
    // longer than the buffer is refused instead of being read forever.
    var small: [8]u8 = undefined;
    var r3: Reader = .fixed("\r\n\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\n\r\n");
    try testing.expectError(error.HeadTooLarge, readHead(&r3, &small));
    var r4: Reader = .fixed("\r\n\r\n\r\n\r\nGET /\r\n\r\n");
    try testing.expectEqualStrings("GET /\r\n", try readHead(&r4, &small));
}

test "ChunkedReader captures trailers when a buffer is provided" {
    // Body decodes as before; the trailer fields are now readable.
    var src: Reader = .fixed("3\r\nabc\r\n0\r\nX-Checksum: deadbeef\r\nX-Rows: 3\r\n\r\n");
    var cbuf: [64]u8 = undefined;
    var tbuf: [128]u8 = undefined;
    var cr: ChunkedReader = .initCapturingTrailers(&src, &cbuf, &tbuf);
    var out: [64]u8 = undefined;
    var w: Writer = .fixed(&out);
    _ = try cr.reader.streamRemaining(&w);
    try testing.expectEqualStrings("abc", w.buffered());
    // Trailers are available once the body is fully consumed.
    try testing.expectEqualStrings("deadbeef", cr.trailer("x-checksum").?); // case-insensitive
    try testing.expectEqualStrings("3", cr.trailer("X-Rows").?);
    try testing.expect(cr.trailer("x-missing") == null);
    try testing.expect(!cr.trailers_overflow);
    var it = cr.iterateTrailers();
    try testing.expectEqualStrings("X-Checksum", it.next().?.name);
    try testing.expectEqualStrings("X-Rows", it.next().?.name);
    try testing.expect(it.next() == null);
}

test "ChunkedReader: trailer capture overflow is flagged, body still decodes" {
    var src: Reader = .fixed("3\r\nabc\r\n0\r\nX-Big: " ++ (strRepeat("z", 200)) ++ "\r\n\r\n");
    var cbuf: [64]u8 = undefined;
    var tbuf: [16]u8 = undefined; // too small for the trailer line
    var cr: ChunkedReader = .initCapturingTrailers(&src, &cbuf, &tbuf);
    var out: [64]u8 = undefined;
    var w: Writer = .fixed(&out);
    _ = try cr.reader.streamRemaining(&w); // body unaffected, overflow drained
    try testing.expectEqualStrings("abc", w.buffered());
    try testing.expect(cr.trailers_overflow);
    try testing.expect(cr.trailer("x-big") == null); // dropped, not truncated-in
}

test "ChunkedReader: the trailer section is bounded, in both a single line's length and the number of lines (A1 http F5)" {
    // Before `max_trailer_bytes` existed, NOTHING bounded the trailer
    // section once it was being discarded (`trailer_buf.len == 0`, the
    // common case for a caller that does not want trailers at all):
    // `trailers_overflow` only fires when a buffer was supplied and is too
    // small, and even then the excess is still drained off the wire one
    // line at a time, unbounded. The audit's two shapes: one line far
    // larger than any real trailer, and many small lines that individually
    // look harmless.
    const one_huge_line = "3\r\nabc\r\n0\r\nX-Big: " ++ (strRepeat("z", 40_000)) ++ "\r\n\r\n";
    const many_small_lines = "3\r\nabc\r\n0\r\n" ++ (strRepeat("A: 1\r\n", 6_000)) ++ "\r\n";
    for ([_][]const u8{ one_huge_line, many_small_lines }) |wire| {
        // Discarding (no trailer_buf) — the shape that previously had no
        // bound at all.
        {
            var src: Reader = .fixed(wire);
            var cbuf: [64]u8 = undefined;
            var cr: ChunkedReader = .init(&src, &cbuf);
            var out: [64]u8 = undefined;
            var w: Writer = .fixed(&out);
            try testing.expectError(error.ReadFailed, cr.reader.streamRemaining(&w));
            try testing.expectEqual(ChunkedReader.FailReason.trailer_too_large, cr.fail_reason.?);
        }
        // Capturing into a buffer big enough that `trailers_overflow` alone
        // would never have caught this — the cap is on wire bytes consumed,
        // not on what fits the capture buffer.
        {
            var src: Reader = .fixed(wire);
            var cbuf: [64]u8 = undefined;
            var tbuf: [64 * 1024]u8 = undefined;
            var cr: ChunkedReader = .initCapturingTrailers(&src, &cbuf, &tbuf);
            var out: [64]u8 = undefined;
            var w: Writer = .fixed(&out);
            try testing.expectError(error.ReadFailed, cr.reader.streamRemaining(&w));
            try testing.expectEqual(ChunkedReader.FailReason.trailer_too_large, cr.fail_reason.?);
        }
    }
    // Positive control: a real, modestly sized trailer section is unaffected.
    try expectChunkedDecode("3\r\nabc\r\n0\r\nX-Checksum: deadbeef\r\n\r\n", "abc");
}

test "ContentLengthReader yields exactly n bytes" {
    var src: Reader = .fixed("hello, worldEXTRA");
    var buf: [8]u8 = undefined;
    var clr: ContentLengthReader = .init(&src, 12, &buf);
    var out: [64]u8 = undefined;
    var w: Writer = .fixed(&out);
    const n = try clr.reader.streamRemaining(&w);
    try testing.expectEqual(@as(usize, 12), n);
    try testing.expectEqualStrings("hello, world", w.buffered());
    // The excess stays on the underlying stream.
    try testing.expectEqualStrings("EXTRA", try src.take(5));
}

test "ContentLengthReader detects truncation" {
    var src: Reader = .fixed("shrt");
    var buf: [8]u8 = undefined;
    var clr: ContentLengthReader = .init(&src, 10, &buf);
    var out: [64]u8 = undefined;
    var w: Writer = .fixed(&out);
    try testing.expectError(error.ReadFailed, clr.reader.streamRemaining(&w));
    try testing.expect(clr.truncated);
}

test "ChunkedWriter emits parseable chunked bodies" {
    var out: [256]u8 = undefined;
    var sink: Writer = .fixed(&out);
    var cbuf: [8]u8 = undefined; // small on purpose: forces multiple chunks
    var cw: ChunkedWriter = try .init(&sink, &cbuf);

    try cw.writer.writeAll("Hello, chunked world!");
    try cw.writer.print(" n={d}", .{42});
    try cw.finish();

    // Exact wire format is chunk-size dependent; verify by round-trip decode.
    var src: Reader = .fixed(sink.buffered());
    var dbuf: [16]u8 = undefined;
    var cr: ChunkedReader = .init(&src, &dbuf);
    var plain: [128]u8 = undefined;
    var w: Writer = .fixed(&plain);
    _ = try cr.reader.streamRemaining(&w);
    try testing.expectEqualStrings("Hello, chunked world! n=42", w.buffered());
}

test "ChunkedWriter: empty body is just the terminator" {
    var out: [16]u8 = undefined;
    var sink: Writer = .fixed(&out);
    var cbuf: [8]u8 = undefined;
    var cw: ChunkedWriter = try .init(&sink, &cbuf);
    try cw.finish();
    try testing.expectEqualStrings("0\r\n\r\n", sink.buffered());
}

test "ChunkedWriter: single small write is one exact chunk" {
    var out: [64]u8 = undefined;
    var sink: Writer = .fixed(&out);
    var cbuf: [32]u8 = undefined;
    var cw: ChunkedWriter = try .init(&sink, &cbuf);
    try cw.writer.writeAll("abc");
    try cw.finish();
    try testing.expectEqualStrings("3\r\nabc\r\n0\r\n\r\n", sink.buffered());
}

// ── fuzz: wire-facing parsers, never panic on arbitrary bytes ──────────────
//
// `RequestHead.parse`/`ResponseHead.parse` and `ChunkedReader` are the three
// HTTP/1.x parsers that see raw, attacker-controlled bytes directly off the
// wire (the request/status line + header block, and the chunked
// transfer-coding framing of a body) before any higher layer gets to look
// at them — exactly the "never panic on any input" contract HD1 exists for.

// ⚠ All three used to open with `smith.bytes(&buf)` followed by
// `smith.valueRangeAtMost(u16, 0, buf.len)`. `bytes` copies `min(buf.len,
// in.len)` octets and the ranged draw then reads EIGHT more as a little-endian
// u64, returning the range minimum when fewer remain — so `len` was 0 for every
// input a corpus can carry and all three parsers were handed an EMPTY block
// while the head sat unread in `buf`. Measured on the seed
// `"GET / HTTP/1.1\r\n\r\n"`: `buf[0] == 'G'`, `len == 0`. One `slice` draw
// reads the corpus entry's own length header and hands the bytes over intact.
//
// The buffer stays at 512: the largest head literal this module owns is 74
// octets, and neither `parse` has a size-dependent refusal (`HeadTooLarge`
// belongs to `readHead`, which is not in these harnesses). The 16 KiB
// densely-packed head — the worst case for the linear header scan — has its own
// value test below, which is where a generated fixture belongs.

/// `testkit.fuzz.seed`, aliased so the corpora below read as the heads and
/// chunked streams they are. A corpus entry is not the frame: the length draw
/// reads a little-endian `u32` first, so a raw head would arrive minus its own
/// first four octets. `testkit/src/fuzz.zig` carries the other two hazards.
const seed = @import("testkit").fuzz.seed;

/// Request heads, in the format the length draw reads.
///
/// Both halves of what the value tests pin: the heads that parse (all four
/// framing shapes, both versions, `OPTIONS *`, `Expect:`) and the ones that must
/// be refused — the request-line shapes, the header-syntax shapes, both
/// smuggling vectors (double Host, CL/TE), and the bare-LF terminators, which
/// are the whole reason `stripCrlf` exists.
const request_head_seeds = [_][]const u8{
    seed("GET /x/y?q=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n"), // the ordinary GET
    seed("POST /submit HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\n"), // Content-Length framing
    seed("PUT /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n"), // chunked wins, `has_content_length` still set
    seed("GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n"), // the 1.0 persistence opt-in
    seed("OPTIONS * HTTP/1.1\r\nHost: h\r\n"), // the asterisk-form target
    seed("POST /u HTTP/1.1\r\nHost: h\r\nExpect: 100-Continue\r\nContent-Length: 1\r\n"), // Expect: 100-continue
    seed("DELETE /d HTTP/1.1\r\nHost: h\r\nConnection: close\r\n"), // Connection: close
    seed("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 7\r\nContent-Length: 7\r\n"), // duplicate identical lengths are tolerated
    seed("GET / HTTP/1.1\r\nHost: h\r\nX-A: 1\r\nX-B: 2\r\n"), // several ordinary headers, for `iterate`
    seed("GET\r\n"), // no spaces in the request line
    seed("GET / HTTP/1.1 extra\r\n"), // a third space
    seed("G@T / HTTP/1.1\r\n"), // '@' is not a tchar
    seed("GET / http/1.1\r\n"), // the version name is case-sensitive
    seed("GET / HTTP/2.0\r\n"), // UnsupportedVersion, not MalformedHead
    seed("PRI * HTTP/2.0\r\n"), // the h2 preface arriving at an h1 parser
    seed("GET / HTTP/1.1\r\nBad Name: x\r\n"), // whitespace before the colon
    seed("GET / HTTP/1.1\r\nA: 1\r\n folded\r\n"), // obs-fold
    seed("GET / HTTP/1.1\r\nX: va\x00lue\r\n"), // a NUL inside a field value
    seed("GET /caf\xc3\xa9 HTTP/1.1\r\n"), // a non-ASCII byte in the request-target
    seed("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n"), // two Host headers: request smuggling
    seed("GET / HTTP/1.1\r\nHost: u@h\r\n"), // userinfo in the Host
    seed("POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked, chunked\r\n"), // the TE.TE double-chunk vector
    seed("POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n"), // chunked not the sole coding
    seed("POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: +5\r\n"), // a signed Content-Length
    seed("GET / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n"), // conflicting lengths
    seed("GET / HTTP/1.1\nHost: h\r\n"), // a bare-LF request line
    seed("GET / HTTP/1.1\r\nHost: h\nAccept: */*\r\n"), // a bare-LF header line
};

const fz = @import("fuzz_test.zig");
const HeadMark = fz.Marker(enum { rejected, parsed, with_headers });
const RespMark = fz.Marker(enum { rejected, parsed, with_headers });
const ChunkMark = fz.Marker(enum { refused, decoded });

test "fuzz: RequestHead.parse never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzRequestHeadParseSmith, .{ .corpus = &request_head_seeds });
}

test "fuzz driver: HTTP_FUZZ (h1-request-head)" {
    try fz.fuzz_driver.run(fuzzRequestHeadParse, .{ .prefix = "HTTP_FUZZ", .name = "http-h1-request-head" });
}

test "fuzz harness: request head, 300 seeds, reaches every outcome" {
    try HeadMark.reach(fuzzRequestHeadParse, "http-h1-request-head", 300);
}

fn fuzzRequestHeadParseSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzRequestHeadParse, smith, script[0..n]);
}

fn fuzzRequestHeadParse(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [512]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, &request_head_seeds);
    const head = RequestHead.parse(buf[0..len]) catch return HeadMark.mark(.rejected);
    HeadMark.mark(.parsed);
    var it = head.iterate();
    if (it.next() != null) HeadMark.mark(.with_headers);
}

test "corpus: every request-head seed reaches the parser, and what it walked is pinned" {
    // ⭐ The measurement, executable rather than written in a comment. The seed
    // count is one number and the headers walked is the other: `parse("")` is
    // `error.MalformedHead`, so a bare "some seeds were accepted" would already
    // have been satisfied by a corpus of one-line request lines carrying no
    // header block at all — and the header block is where every framing and
    // smuggling decision in this file is made.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var headers_walked: usize = 0;
    for (request_head_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const head = RequestHead.parse(buf[0..len]) catch continue;
        accepted += 1;
        var it = head.iterate();
        while (it.next()) |_| headers_walked += 1;
    }
    try testing.expectEqual(request_head_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 27 seeds non-empty, 0 accepted and 0 headers
    // walked before the draw was fixed; 27 / 11 / 24 after.
    try testing.expectEqual(@as(usize, 11), accepted);
    try testing.expectEqual(@as(usize, 24), headers_walked);
}

/// Response heads, in the format the length draw reads. Same split: the status
/// lines and framing headers that parse, then every refusal the value tests
/// pin — a client believes far more of a response than a server does of a
/// request, so the refusals are the load-bearing half here.
const response_head_seeds = [_][]const u8{
    seed("HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n"), // the ordinary response head
    seed("HTTP/1.1 204\r\n"), // a status line with no reason phrase
    seed("HTTP/1.0 302 Found\r\n"), // the 1.0 version flag
    seed("HTTP/1.1 404 Not Found\r\n"), // a multi-word reason phrase
    seed("HTTP/1.1 200 OK\r\nContent-Length: 42\r\nServer: x\r\n"), // Content-Length framing
    seed("HTTP/1.1 200 OK\r\nContent-Length: 42\r\nTransfer-Encoding: gzip, Chunked\r\n"), // a coding list: not the sole `chunked`
    seed("HTTP/1.1 200 OK\r\nConnection: keep-alive, Close\r\n"), // a two-token Connection list
    seed("HTTP/1.0 200 OK\r\nConnection: Keep-Alive\r\n"), // the 1.0 persistence opt-in
    seed("HTTP/1.1 301 Moved\r\nLocation: /new\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n"), // a repeated header, for `iterate`
    seed("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nContent-Length: 7\r\n"), // duplicate identical lengths are tolerated
    seed("HTTP/1.1\r\n"), // a status line too short to hold a status code
    seed("HTTP/1.1 20 OK\r\n"), // a two-digit status
    seed("HTTP/1.1 abc\r\n"), // a non-numeric status
    seed("ICY 200 OK\r\n"), // the Shoutcast status line: not HTTP at all
    seed("HTTP/2.0 200 OK\r\n"), // UnsupportedVersion
    seed("HTTP/1.9 200 OK\r\n"), // an unknown 1.x minor
    seed("HTTP/1.1 200 OK\r\nNoColonHere\r\n"), // a header line with no colon
    seed("HTTP/1.1 200 OK\r\n: empty-name\r\n"), // an empty header name
    seed("HTTP/1.1 200 OK\r\nBad Name: x\r\n"), // whitespace before the colon
    seed("HTTP/1.1 200 OK\r\nA: 1\r\n folded\r\n"), // obs-fold
    seed("HTTP/1.1 200 OK\r\nContent-Length: 12x\r\n"), // trailing garbage in a length
    seed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n"), // conflicting lengths
    seed("HTTP/1.1 200 OK\r\nContent-Length: \r\n"), // an empty length
    seed("HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n"), // a length that overflows u64
};

test "fuzz: ResponseHead.parse never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzResponseHeadParseSmith, .{ .corpus = &response_head_seeds });
}

test "fuzz driver: HTTP_FUZZ (h1-response-head)" {
    try fz.fuzz_driver.run(fuzzResponseHeadParse, .{ .prefix = "HTTP_FUZZ", .name = "http-h1-response-head" });
}

test "fuzz harness: response head, 300 seeds, reaches every outcome" {
    try RespMark.reach(fuzzResponseHeadParse, "http-h1-response-head", 300);
}

fn fuzzResponseHeadParseSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzResponseHeadParse, smith, script[0..n]);
}

fn fuzzResponseHeadParse(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [512]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, &response_head_seeds);
    const head = ResponseHead.parse(buf[0..len]) catch return RespMark.mark(.rejected);
    RespMark.mark(.parsed);
    var it = head.iterate();
    if (it.next() != null) RespMark.mark(.with_headers);
}

test "corpus: every response-head seed reaches the parser, and what it walked is pinned" {
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var headers_walked: usize = 0;
    for (response_head_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const head = ResponseHead.parse(buf[0..len]) catch continue;
        accepted += 1;
        var it = head.iterate();
        while (it.next()) |_| headers_walked += 1;
    }
    try testing.expectEqual(response_head_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 24 seeds non-empty, 0 accepted and 0 headers
    // walked before the draw was fixed; 24 / 10 / 13 after.
    try testing.expectEqual(@as(usize, 10), accepted);
    try testing.expectEqual(@as(usize, 13), headers_walked);
}

/// Chunked transfer-coding streams, in the format the length draw reads. The
/// decoded bodies stay well inside the 512-octet output buffer below, so a seed
/// is never truncated by the sink rather than by the decoder.
const chunked_seeds = [_][]const u8{
    seed("4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\n\r\n"), // the RFC's own example, three chunks
    seed("0\r\n\r\n"), // an empty body: just the terminator
    seed("a\r\n0123456789\r\n0\r\n\r\n"), // a lower-case hex size
    seed("A\r\n0123456789\r\n0\r\n\r\n"), // the same size in upper case
    seed("3;ext=1;q=\"x\"\r\nabc\r\n0\r\n\r\n"), // chunk extensions, one of them quoted
    seed("3\r\nabc\r\n0\r\nX-Trailer: v\r\nX-More: w\r\n\r\n"), // two trailer fields
    seed("3\r\nabc\r\n0\r\nX-Checksum: deadbeef\r\nX-Rows: 3\r\n\r\n"), // the trailers the capture test pins
    seed("zz\r\nab\r\n0\r\n\r\n"), // a chunk size that is not hex
    seed("\r\nab\r\n0\r\n\r\n"), // an empty chunk-size line
    seed("3\r\nabcX\r\n0\r\n\r\n"), // a chunk not followed by CRLF
    seed("5\r\nab"), // a chunk truncated mid-data
    seed("3\r\nabc\r\n"), // truncated before the terminating chunk
    seed("3\r\nabc\r\n0\r\n"), // terminating chunk with no final CRLF
    seed("ffffffffffffffff\r\n"), // a chunk size at the u64 ceiling
    seed("10000000000000000\r\n"), // a chunk size one hex digit past it
    seed("1\r\na\r\n1\r\nb\r\n1\r\nc\r\n1\r\nd\r\n0\r\n\r\n"), // many one-octet chunks: the refill path
};

test "fuzz: ChunkedReader never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzChunkedReaderSmith, .{ .corpus = &chunked_seeds });
}

test "fuzz driver: HTTP_FUZZ (h1-chunked)" {
    try fz.fuzz_driver.run(fuzzChunkedReader, .{ .prefix = "HTTP_FUZZ", .name = "http-h1-chunked" });
}

test "fuzz harness: chunked reader, 300 seeds, reaches every outcome" {
    try ChunkMark.reach(fuzzChunkedReader, "http-h1-chunked", 300);
}

fn fuzzChunkedReaderSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzChunkedReader, smith, script[0..n]);
}

fn fuzzChunkedReader(comptime S: type, fsrc: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [512]u8 = undefined;
    const len: usize = fz.drawInput(S, fsrc, &buf, &chunked_seeds);

    var src: Reader = .fixed(buf[0..len]);
    var cbuf: [64]u8 = undefined;
    var trailer_buf: [64]u8 = undefined;
    var cr: ChunkedReader = .initCapturingTrailers(&src, &cbuf, &trailer_buf);
    var out: [512]u8 = undefined;
    var w: Writer = .fixed(&out);
    // A malformed/truncated chunked stream surfaces as `error.ReadFailed`
    // (see `ChunkedReader.fail_reason`), never a panic or an infinite loop
    // (the fixed output buffer bounds `streamRemaining`'s work even if it
    // did loop).
    if (cr.reader.streamRemaining(&w)) |_| {
        if (w.buffered().len != 0) ChunkMark.mark(.decoded);
    } else |_| ChunkMark.mark(.refused);
}

test "corpus: every chunked seed reaches the decoder, and the octets decoded are pinned" {
    // Decoded octets rather than "no error": `streamRemaining` over an EMPTY
    // stream returns cleanly with nothing written, so a guard that only asked
    // whether the call succeeded would have been green on the collapsed draw
    // it exists to catch. Octets an empty stream cannot produce is the number
    // that falls.
    var nonempty: usize = 0;
    var decoded_octets: usize = 0;
    var refused: usize = 0;
    var trailers_seen: usize = 0;
    for (chunked_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;

        var src: Reader = .fixed(buf[0..len]);
        var cbuf: [64]u8 = undefined;
        var trailer_buf: [64]u8 = undefined;
        var cr: ChunkedReader = .initCapturingTrailers(&src, &cbuf, &trailer_buf);
        var out: [512]u8 = undefined;
        var w: Writer = .fixed(&out);
        if (cr.reader.streamRemaining(&w)) |_| {
            decoded_octets += w.buffered().len;
        } else |_| {
            refused += 1;
            decoded_octets += w.buffered().len; // a truncated stream still decodes a prefix
        }
        if (cr.trailers().len != 0) trailers_seen += 1;
    }
    try testing.expectEqual(chunked_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 16 seeds non-empty, 0 octets decoded, 0
    // refusals and 0 trailer blocks before the draw was fixed;
    // 16 / 67 / 8 / 2 after.
    try testing.expectEqual(@as(usize, 67), decoded_octets);
    try testing.expectEqual(@as(usize, 8), refused);
    try testing.expectEqual(@as(usize, 2), trailers_seen);
}

test "RequestHead: a head packed with minimal headers is bounded by bytes, not by a count" {
    // The backlog carried "max-header-count cap" as an open hardening item.
    // There is no per-header allocation to cap: the head is one borrowed byte
    // block bounded by the server's `max_header_bytes` (16 KiB by default),
    // and lookups scan it. This pins what that bound actually buys — a head
    // filled with the smallest legal headers, which is the worst case for a
    // linear scan, still parses and still answers lookups correctly.
    //
    // 16 KiB of `a0:\r\n`-shaped lines is ~2700 headers; ten lookups over that
    // is a few hundred thousand byte comparisons, which is not a denial of
    // service. A separate count cap would bound the same thing twice.
    const allocator = testing.allocator;
    var head: std.ArrayList(u8) = .empty;
    defer head.deinit(allocator);
    try head.appendSlice(allocator, "GET / HTTP/1.1\r\nHost: h\r\n");
    var i: usize = 0;
    while (head.items.len < 16 * 1024 - 32) : (i += 1) {
        var line_buf: [32]u8 = undefined;
        try head.appendSlice(allocator, try std.mem.print(&line_buf, "h{d}: v\r\n", .{i}));
    }
    // The header we look for is LAST, so the scan cannot short-circuit early.
    try head.appendSlice(allocator, "x-needle: found\r\n");

    const parsed = try RequestHead.parse(head.items);
    try testing.expectEqualStrings("h", parsed.host.?);
    try testing.expectEqualStrings("found", parsed.header("x-needle").?);
    try testing.expectEqual(@as(?[]const u8, null), parsed.header("x-absent"));
    try testing.expect(i > 1000); // the head really is densely packed

    // Every line still iterates in wire order.
    var seen: usize = 0;
    var it = parsed.iterate();
    while (it.next()) |_| seen += 1;
    try testing.expectEqual(i + 2, seen); // Host + the h<N> lines + x-needle
}

test "isValidFieldValue: every byte at every position of every path length agrees with the RFC 9110 rule" {
    // One control byte anywhere must fail on every length path (scalar
    // triple, two SWAR widths, vector + overlapping tail); legal bytes, incl.
    // HTAB and obs-text, must pass. Reference: the per-byte predicate.
    var buf: [48]u8 = undefined;
    for (0..buf.len) |len| {
        for (0..256) |c| {
            const byte: u8 = @intCast(c);
            const legal = !((byte < 0x20 and byte != '\t') or byte == 0x7f);
            for (0..len) |pos| {
                @memset(buf[0..len], 'a');
                buf[pos] = byte;
                try std.testing.expectEqual(legal, isValidFieldValue(buf[0..len]));
            }
        }
        @memset(buf[0..len], 0x80);
        try std.testing.expect(isValidFieldValue(buf[0..len]));
    }
    try std.testing.expect(isValidFieldValue(""));
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── whole-module mutation run 2026-11-06: tests the schemata asked for ──────

test "readHead: a two-byte line that is not CRLF is a bare LF, never the terminator" {
    // `x\n` has raw length 2 like the real terminator `\r\n`; only the
    // blank latch tells them apart. Taken for the terminator, the head
    // would end early and the bytes behind it would ride along as body.
    for ([_][]const u8{ "GET / HTTP/1.1\r\nx\nHost: a\r\n\r\n", "GET / HTTP/1.1\r\n\n\r\n" }) |wire| {
        var r: Reader = .fixed(wire);
        var buf: [128]u8 = undefined;
        try testing.expectError(error.MalformedHead, readHead(&r, &buf));
    }
    // And the real terminator still ends it.
    var r: Reader = .fixed("GET / HTTP/1.1\r\nHost: a\r\n\r\nrest");
    var buf: [128]u8 = undefined;
    try testing.expectEqualStrings("GET / HTTP/1.1\r\nHost: a\r\n", try readHead(&r, &buf));
}

test "ChunkedReader: a quoted-pair in a chunk extension must name a legal byte" {
    // The `\` of a quoted-pair may only be followed by HTAB / SP / VCHAR /
    // obs-text (RFC 9110 §5.6.4): a control byte or DEL behind it is refused
    // even though the quoted-string closes properly afterwards.
    const rejected = [_][]const u8{
        "3;a=\"x\\\x01\"\r\nabc\r\n0\r\n\r\n",
        "3;a=\"x\\\x00\"\r\nabc\r\n0\r\n\r\n",
        "3;a=\"x\\\x7f\"\r\nabc\r\n0\r\n\r\n",
    };
    for (rejected) |wire| {
        var src: Reader = .fixed(wire);
        var cbuf: [64]u8 = undefined;
        var cr: ChunkedReader = .init(&src, &cbuf);
        var out: [256]u8 = undefined;
        var w: Writer = .fixed(&out);
        try testing.expectError(error.ReadFailed, cr.reader.streamRemaining(&w));
        try testing.expectEqual(ChunkedReader.FailReason.malformed_chunk, cr.fail_reason.?);
    }
    // The legal bytes behind a backslash (TAB, SP, DEL excluded, obs-text) pass.
    try expectChunkedDecode("3;a=\"x\\\t\\ \\\x80\"\r\nabc\r\n0\r\n\r\n", "abc");
}

test "ChunkedWriter: a drain with nothing to send emits nothing, not the terminator" {
    var out: [16]u8 = undefined;
    var sink: Writer = .fixed(&out);
    var cbuf: [8]u8 = undefined;
    var cw: ChunkedWriter = try .init(&sink, &cbuf);
    try testing.expectEqual(@as(usize, 0), try cw.writer.vtable.drain(&cw.writer, &.{""}, 1));
    try testing.expectEqual(@as(usize, 0), try cw.writer.vtable.drain(&cw.writer, &.{ "", "" }, 0));
    try testing.expectEqualStrings("", sink.buffered());
    try cw.finish();
    try testing.expectEqualStrings("0\r\n\r\n", sink.buffered());
}

test "ResponseHead.parse: every digit of the status code is accepted, the bytes around them are not" {
    for ([_][]const u8{ "100", "199", "299", "399", "499", "599", "909", "990" }) |code| {
        var buf: [32]u8 = undefined;
        const block = try std.fmt.bufPrint(&buf, "HTTP/1.1 {s} X\r\n", .{code});
        const h = try ResponseHead.parse(block);
        try testing.expectEqual(try std.fmt.parseInt(u16, code, 10), h.status);
    }
    // '/' and ':' sit just outside '0'..'9'.
    for ([_][]const u8{ "HTTP/1.1 2/0 X\r\n", "HTTP/1.1 20: X\r\n", "HTTP/1.1 :00 X\r\n", "HTTP/1.1 /00 X\r\n" }) |block| {
        try testing.expectError(error.MalformedHead, ResponseHead.parse(block));
    }
}

test "ChunkedWriter.init refuses an empty buffer (2026-11-07)" {
    var sink: [16]u8 = undefined;
    var out: Writer = .fixed(&sink);
    try std.testing.expectError(error.EmptyBuffer, ChunkedWriter.init(&out, &.{}));
    var one: [1]u8 = undefined;
    _ = try ChunkedWriter.init(&out, &one);
}

// ── mutation run 2026-11-12 (server half): tests for survivors ──────────────

test "mutation-a: only HTTP/1.0 and HTTP/1.1 are versions, byte by byte" {
    for ([_][]const u8{ "HTTP/2.1", "HTTP/1x1", "HTTP/2.0", "HTTP/1.2", "HTTP/0.9" }) |v| {
        var req_buf: [64]u8 = undefined;
        const req = try std.fmt.bufPrint(&req_buf, "GET / {s}\r\nHost: t\r\n\r\n", .{v});
        try std.testing.expectError(error.UnsupportedVersion, RequestHead.parse(req));
        var resp_buf: [64]u8 = undefined;
        const resp = try std.fmt.bufPrint(&resp_buf, "{s} 200 OK\r\nContent-Length: 0\r\n\r\n", .{v});
        try std.testing.expectError(error.UnsupportedVersion, ResponseHead.parse(resp));
    }
    _ = try RequestHead.parse("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    _ = try ResponseHead.parse("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n");
}

test "mutation-a: a chunk extension may have whitespace before a later semicolon, never at its end" {
    try testing.expect(isChunkExt(""));
    try testing.expect(isChunkExt(";a=1;b=2"));
    try testing.expect(isChunkExt(";a=1 ;b=2"));
    try testing.expect(isChunkExt(";a \t;b"));
    try testing.expect(!isChunkExt(";a=1 x"));
    try testing.expect(!isChunkExt("a=1"));
}

fn maH1FailStream(_: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
    return error.ReadFailed;
}

test "mutation-a: head and chunk parsing refuse an empty or bare-LF line, and a failing transport stays ReadFailed" {
    // An empty first line is a malformed head, never an out-of-range read.
    try testing.expectError(error.MalformedHead, RequestHead.parse("\nGET / HTTP/1.1\r\nHost: x\r\n\r\n"));
    // 12 or more bytes that do not start with HTTP/.
    try testing.expectError(error.MalformedHead, ResponseHead.parse("XTTP/1.1 200 OK\r\n\r\n"));
    // A block with no CRLF at all has nothing to unfold.
    var blk = "abc".*;
    unfoldObsFold(&blk);
    try testing.expectEqualStrings("abc", &blk);
    // A transport that fails while the head is read is ReadFailed, not a framing verdict.
    var rb: [16]u8 = undefined;
    var failing: std.Io.Reader = .{ .vtable = &.{ .stream = maH1FailStream }, .buffer = &rb, .seek = 0, .end = 0 };
    var head_buf: [64]u8 = undefined;
    try testing.expectError(error.ReadFailed, readHead(&failing, &head_buf));
    // A chunk-size line that is a lone LF (one byte) is malformed.
    for ([_][]const u8{ "\n", "\r\n", "5\nhello\r\n0\r\n\r\n" }) |wire| {
        var src: std.Io.Reader = .fixed(wire);
        var cb: [32]u8 = undefined;
        var cr: ChunkedReader = .init(&src, &cb);
        var sink_buf: [64]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try testing.expectError(error.ReadFailed, cr.reader.streamRemaining(&sink));
    }
}

test "mutation 2026-11-28: skipped blank lines are counted in bytes against the head limit, a head that follows them is judged by it" {
    // Eight bytes of blank lines in an eight-byte buffer are allowed, a ninth
    // is not -- and a short valid head after the fifth one does not rescue it.
    var small: [8]u8 = undefined;
    var r1: Reader = .fixed("\r\n\r\n\r\n\r\n\r\nGET /\r\n\r\n");
    try testing.expectError(error.HeadTooLarge, readHead(&r1, &small));
    var r2: Reader = .fixed("\r\n\r\n\r\n\r\nGET /\r\n\r\n");
    try testing.expectEqualStrings("GET /\r\n", try readHead(&r2, &small));
    // A blank line after the first line of a head ends it: it is not skipped.
    var buf: [64]u8 = undefined;
    var r3: Reader = .fixed("GET / HTTP/1.1\r\n\r\nGET /next HTTP/1.1\r\n\r\n");
    try testing.expectEqualStrings("GET / HTTP/1.1\r\n", try readHead(&r3, &buf));
    try testing.expectEqualStrings("GET /next HTTP/1.1\r\n", try readHead(&r3, &buf));
}

test "mutation 2026-11-28: a trailer line cut by a small capture buffer is not judged on its missing colon" {
    // The trailer buffer holds eight bytes: the field name is longer, so the
    // line is cut before any colon shows. Nothing is wrong with it yet.
    var src: Reader = .fixed("3\r\nabc\r\n0\r\nX-Long-Trailer-Name: v\r\n\r\n");
    var cbuf: [64]u8 = undefined;
    var tbuf: [8]u8 = undefined;
    var cr: ChunkedReader = .initCapturingTrailers(&src, &cbuf, &tbuf);
    var out: [64]u8 = undefined;
    var w: Writer = .fixed(&out);
    _ = try cr.reader.streamRemaining(&w);
    try testing.expectEqualStrings("abc", w.buffered());
    // The same cut line with an invalid byte among the kept ones is refused.
    var src2: Reader = .fixed("3\r\nabc\r\n0\r\nX Long-Trailer-Name: v\r\n\r\n");
    var cr2: ChunkedReader = .initCapturingTrailers(&src2, &cbuf, &tbuf);
    var w2: Writer = .fixed(&out);
    try testing.expectError(error.ReadFailed, cr2.reader.streamRemaining(&w2));
}

test "mutation 2026-11-28: chunk-ext BWS after the semicolon is accepted (RFC 9112 7.1.1), whitespace alone is not an extension" {
    for ([_][]const u8{
        "3; a\r\nabc\r\n0\r\n\r\n",
        "3 ;\ta=b\r\nabc\r\n0\r\n\r\n",
        "3;a;b=c\r\nabc\r\n0\r\n\r\n",
    }) |wire| try expectChunkedDecode(wire, "abc");
    for ([_][]const u8{
        "3\t\r\nabc\r\n0\r\n\r\n",
        "3 ; \r\nabc\r\n0\r\n\r\n", // a ';' with no name
        "3 x\r\nabc\r\n0\r\n\r\n",
    }) |wire| {
        var src: Reader = .fixed(wire);
        var cbuf: [64]u8 = undefined;
        var cr: ChunkedReader = .init(&src, &cbuf);
        var out: [64]u8 = undefined;
        var w: Writer = .fixed(&out);
        try testing.expectError(error.ReadFailed, cr.reader.streamRemaining(&w));
    }
}
