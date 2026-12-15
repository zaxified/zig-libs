// SPDX-License-Identifier: MIT

//! PEM armour (RFC 7468 textual encoding, plus the RFC 1421 header lines
//! OpenSSL still writes for a legacy encrypted key).
//!
//! The block walk is safe over text that holds secret blocks: it never feeds
//! a body to a Boyer-Moore-Horspool search (`std.mem.find`), whose skip table
//! is indexed by the text's characters. A body is crossed by a scan for its
//! END line's first `-`, a compare that is false on every base64 character,
//! so the walk depends on the body's length, not on its characters. The
//! search for a BEGIN line is such a search, so text that is a private key's
//! DER (a caller that takes PEM or DER tries PEM first) is recognised by its
//! first octets and not walked at all (`isKeyDer`). The body
//! is decoded by `b64ct`, in constant time. (Moved here from
//! `tlsserver/src/keys.zig` `BlockIterator` and `acme/src/x509.zig`
//! `pemBlockStart`, ctgrind 2026-10-18.)

const std = @import("std");
const b64ct = @import("b64ct");

const b64 = b64ct.standard;

pub const Error = error{
    /// A BEGIN line without its END line, an END line naming another label,
    /// a label that runs past its line, or an unterminated header block.
    InvalidPem,
};

/// The longest label accepted (`ENCRYPTED PRIVATE KEY` is 21; RFC 7468's
/// labels are all well under this).
pub const max_label_len = 64;

pub const Block = struct {
    label: []const u8,
    /// The base64 text between the BEGIN line (or its RFC 1421 headers)
    /// and the END line, whitespace included.
    body: []const u8,
    /// The RFC 1421 header lines (`Proc-Type: ...`), empty when absent.
    headers: []const u8,

    /// RFC 1421 `Proc-Type: 4,ENCRYPTED`: OpenSSL's legacy encrypted key.
    pub fn isEncrypted(b: Block) bool {
        var it = std.mem.splitScalar(u8, b.headers, '\n');
        while (it.next()) |line| {
            const l = std.mem.trimEnd(u8, line, "\r");
            if (std.mem.startsWith(u8, l, "Proc-Type:") and std.mem.find(u8, l, "ENCRYPTED") != null) return true;
        }
        return false;
    }

    /// The value of the first RFC 1421 header named `name` (case-sensitive,
    /// as Go's `pem.Block.Headers` keys are), with the blanks around it
    /// trimmed; null when there is none. Headers are public text.
    pub fn header(b: Block, name: []const u8) ?[]const u8 {
        var it = b.headerIterator();
        while (it.next()) |h| if (std.mem.eql(u8, h.name, name)) return h.value;
        return null;
    }

    /// Every header in file order.
    pub fn headerIterator(b: Block) HeaderIterator {
        return .{ .lines = std.mem.splitScalar(u8, b.headers, '\n') };
    }

    /// Decodes the body into `out` (constant time in the body's characters).
    /// `NoSpaceLeft` when `out` is too small (`decodedLenBound` sizes it);
    /// an empty body or a non-base64 character is `InvalidPem`.
    pub fn decode(b: Block, out: []u8) (Error || error{NoSpaceLeft})![]u8 {
        const der = b64.decodeIgnoring(out, b.body, b64ct.pem_whitespace) catch |err| return switch (err) {
            error.NoSpaceLeft => error.NoSpaceLeft,
            else => error.InvalidPem,
        };
        if (der.len == 0) return error.InvalidPem;
        return der;
    }

    /// An upper bound on `decode`'s output length.
    pub fn decodedLenBound(b: Block) usize {
        return b64.maxDecodedLen(b.body.len);
    }
};

/// One RFC 1421 header line: `name: value`.
pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const HeaderIterator = struct {
    lines: std.mem.SplitIterator(u8, .scalar),

    pub fn next(it: *HeaderIterator) ?Header {
        while (it.lines.next()) |raw| {
            const line = std.mem.trimEnd(u8, raw, "\r");
            const colon = std.mem.findScalar(u8, line, ':') orelse continue; // the blank line closing the block
            return .{ .name = line[0..colon], .value = std.mem.trim(u8, line[colon + 1 ..], " \t") };
        }
        return null;
    }
};

/// Every `-----BEGIN <label>-----` block of `text`, in order. Text between
/// blocks is ignored (comments, `openssl` `-text` output, `EC PARAMETERS`
/// blocks are just other blocks), and so is a `-----BEGIN ` that does not
/// start a well-formed BEGIN line (a label of at most `max_label_len` bytes
/// closed by five dashes on the same line), as Go's `pem.Decode` skips it.
/// A block whose BEGIN line is well formed but whose END line is missing or
/// names another label is an error, never skipped: it would otherwise
/// swallow the next block's BEGIN. The body may start on the BEGIN line
/// itself (a one-line PEM, as CI secret stores keep them). `pos` is where
/// the walk stands: the text after the last block returned.
pub const Iterator = struct {
    text: []const u8,
    pos: usize = 0,

    /// DER is not PEM: over the DER of a private key the walk starts at its
    /// end, so no search reads the key's octets.
    pub fn init(text: []const u8) Iterator {
        return .{ .text = text, .pos = if (isKeyDer(text)) text.len else 0 };
    }

    pub fn next(it: *Iterator) Error!?Block {
        const begin = "-----BEGIN ";
        const end = "-----END ";
        const dashes = "-----";
        var bi: usize = undefined;
        var label: []const u8 = undefined;
        var label_end: usize = undefined;
        while (true) {
            bi = std.mem.findPos(u8, it.text, it.pos, begin) orelse {
                it.pos = it.text.len;
                return null;
            };
            const label_start = bi + begin.len;
            // The label ends at the first '-' (RFC 7468 labels hold none) and
            // must be followed by the five dashes on the same line; anything
            // else is not a BEGIN line, and the search goes on after it.
            it.pos = label_start;
            label_end = std.mem.findScalarPos(u8, it.text, label_start, '-') orelse continue;
            label = it.text[label_start..label_end];
            if (label.len > max_label_len or std.mem.findAny(u8, label, "\r\n") != null) continue;
            if (!std.mem.startsWith(u8, it.text[label_end..], dashes)) continue;
            break;
        }
        var body_start = label_end + dashes.len;
        // Rest of the BEGIN line: only optional trailing whitespace.
        while (body_start < it.text.len and (it.text[body_start] == ' ' or it.text[body_start] == '\t')) body_start += 1;
        if (body_start < it.text.len and it.text[body_start] == '\r') body_start += 1;
        if (body_start < it.text.len and it.text[body_start] == '\n') body_start += 1;

        // RFC 1421 headers: public text, up to the first empty line. A
        // header line is a token of header-name characters and a ':';
        // base64 has no ':', so a body line never qualifies.
        var headers: []const u8 = &.{};
        if (startsHeader(it.text[body_start..])) {
            const h_start = body_start;
            while (true) {
                const eol = std.mem.findScalarPos(u8, it.text, body_start, '\n') orelse return error.InvalidPem;
                const line = std.mem.trimEnd(u8, it.text[body_start..eol], "\r");
                body_start = eol + 1;
                if (line.len == 0) break;
            }
            headers = it.text[h_start..body_start];
        }

        const body_end = std.mem.findScalarPos(u8, it.text, body_start, '-') orelse return error.InvalidPem;
        const tail = it.text[body_end..];
        if (!std.mem.startsWith(u8, tail, end) or !std.mem.startsWith(u8, tail[end.len..], label) or
            !std.mem.startsWith(u8, tail[end.len + label.len ..], dashes)) return error.InvalidPem;
        // Past the END marker, not its line: `cat` of files without a final
        // newline puts the next BEGIN on the same line.
        it.pos = body_end + end.len + label.len + dashes.len;
        return .{ .label = label, .body = it.text[body_start..body_end], .headers = headers };
    }
};

/// Whether `text` is, by its first octets and its length, the DER of a private
/// key: one SEQUENCE that fills it exactly and starts with a one-octet INTEGER
/// version (PKCS#8, SEC1 and PKCS#1 all do; an EncryptedPrivateKeyInfo, a
/// certificate or an SPKI holds no plain secret and does not). A '0' that
/// starts ordinary text is no such header. Reads no octet after the version's
/// length.
fn isKeyDer(text: []const u8) bool {
    if (text.len < 4 or text[0] != 0x30) return false;
    var head: usize = 2;
    var len: usize = text[1];
    if (len >= 0x80) {
        const n = len & 0x7f;
        if (n == 0 or n > 4 or text.len < head + n) return false;
        len = 0;
        for (text[head..][0..n]) |b| len = len << 8 | b;
        head += n;
    }
    return text.len - head == len and std.mem.startsWith(u8, text[head..], &.{ 0x02, 0x01 });
}

/// `Proc-Type:` / `DEK-Info:` style: a non-empty token of letters, digits
/// and '-', then ':'. Over a body line this reads no character unless the
/// line holds a ':' (a one-line PEM followed by a comment), and then it
/// classifies every character before the ':' without an early exit, so
/// which characters a secret body holds does not steer it.
fn startsHeader(s: []const u8) bool {
    const eol = std.mem.findScalar(u8, s, '\n') orelse s.len;
    const line = s[0..eol];
    const colon = std.mem.findScalar(u8, line, ':') orelse return false;
    if (colon == 0) return false;
    var bad: u8 = 0;
    for (line[0..colon]) |c| bad |= ~tokenMask(c);
    return bad == 0;
}

/// 0xff for [A-Za-z0-9-], else 0, without a branch on `c`.
fn tokenMask(c: u8) u8 {
    const lower = c | 0x20; // folds A-Z onto a-z (and nothing else onto it)
    return inRange(lower, 'a', 'z') | inRange(c, '0', '9') | b64ct.eqMask(c, '-');
}

/// 0xff for lo <= c <= hi, else 0: the sign bit of each 16-bit difference.
fn inRange(c: u8, lo: u8, hi: u8) u8 {
    const below: u16 = (@as(u16, c) -% lo) >> 15; // 1 iff c < lo
    const above: u16 = (@as(u16, hi) -% c) >> 15; // 1 iff c > hi
    return @as(u8, @truncate(below | above)) -% 1;
}

/// The first block of `text` whose label is `label`.
pub fn find(text: []const u8, label: []const u8) Error!?Block {
    var it: Iterator = .init(text);
    while (try it.next()) |b| if (std.mem.eql(u8, b.label, label)) return b;
    return null;
}

/// Bytes `encode` writes for `der_len` octets under `label`. Saturating,
/// as `b64ct`'s lengths are: a length no buffer can hold comes out as
/// `maxInt(usize)`, and `encode` then reports `NoSpaceLeft`.
pub fn encodedLen(label: []const u8, der_len: usize) usize {
    return encodedLenHeaders(label, &.{}, der_len);
}

/// `encodedLen` with RFC 1421 header lines: `name: value\n` each and one
/// empty line after them.
pub fn encodedLenHeaders(label: []const u8, headers: []const Header, der_len: usize) usize {
    const frame = "-----BEGIN -----\n".len + "-----END -----\n".len;
    var n = b64.encodedWrappedLen(der_len, 64, .lf) +| (frame +| 2 *| label.len); // every line LF-terminated
    if (headers.len != 0) {
        n +|= 1;
        for (headers) |h| n +|= h.name.len +| h.value.len +| 3;
    }
    return n;
}

/// One PEM block (64-column lines, LF), the shape `openssl` writes. The
/// base64 is `b64ct`'s, constant time: safe for a secret DER. `NoSpaceLeft`
/// when `out` is shorter than `encodedLen`; an over-long label or one with a
/// '-' or a line break is `InvalidPem`.
pub fn encode(out: []u8, label: []const u8, der: []const u8) (Error || error{NoSpaceLeft})![]u8 {
    return encodeWithHeaders(out, label, &.{}, der);
}

/// `encode` with RFC 1421 header lines (Go's `pem.Block.Headers`; OpenSSL's
/// `Proc-Type` / `DEK-Info`) between the BEGIN line and the body, followed by
/// an empty line. A `Proc-Type` header goes first and a `DEK-Info` header
/// second wherever they stand in `headers` (RFC 1421 §4.6.1.1 and
/// §4.6.1.3 require that order; OpenSSL writes it); the others keep the
/// caller's order (Go sorts a map, a slice has an order of its own). Header
/// lines are written unfolded and uncapped, as Go and OpenSSL write them.
/// A header name is a
/// non-empty token of letters, digits and '-' -- exactly what `Iterator`
/// reads back as a header -- and a value holds no control byte but a tab
/// (no line break, NUL or DEL); either one breaking that is `InvalidPem`. Leading and trailing blanks of a value do
/// not survive a read (they are trimmed, as Go trims them).
pub fn encodeWithHeaders(out: []u8, label: []const u8, headers: []const Header, der: []const u8) (Error || error{NoSpaceLeft})![]u8 {
    if (label.len > max_label_len or std.mem.findAny(u8, label, "-\r\n") != null) return error.InvalidPem;
    for (headers) |h| {
        if (h.name.len == 0) return error.InvalidPem;
        // No line break, and no other control byte either (NUL, ESC, DEL):
        // a header is text, and a reader that prints it should not have to
        // escape it (coordinator review 2026-11-07). A tab is a blank.
        for (h.value) |c| if ((c < 0x20 and c != '\t') or c == 0x7f) return error.InvalidPem;
        for (h.name) |c| if (tokenMask(c) == 0) return error.InvalidPem;
    }
    const total = encodedLenHeaders(label, headers, der.len);
    if (out.len < total) return error.NoSpaceLeft;
    var w: std.Io.Writer = .fixed(out);
    w.print("-----BEGIN {s}-----\n", .{label}) catch unreachable; // sized above
    if (headers.len != 0) {
        // The first `Proc-Type`, then the first `DEK-Info`; a repeated one
        // is written in its place among the rest.
        const lead = [_][]const u8{ "Proc-Type", "DEK-Info" };
        var lead_at: [lead.len]?usize = @splat(null);
        for (lead, &lead_at) |name, *at| {
            for (headers, 0..) |h, i| if (std.mem.eql(u8, h.name, name)) {
                w.print("{s}: {s}\n", .{ h.name, h.value }) catch unreachable;
                at.* = i;
                break;
            };
        }
        for (headers, 0..) |h, i| {
            if (i == lead_at[0] or i == lead_at[1]) continue;
            w.print("{s}: {s}\n", .{ h.name, h.value }) catch unreachable;
        }
        w.writeAll("\n") catch unreachable;
    }
    const body = b64.encodeWrapped(out[w.end..], der, 64, .lf);
    w.end += body.len;
    w.print("-----END {s}-----\n", .{label}) catch unreachable;
    std.debug.assert(w.end == total);
    return out[0..total];
}

const t = std.testing;

test "iterator: blocks in order, other text ignored, END must match" {
    const text =
        "comment line\n" ++
        "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n" ++
        "-----BEGIN X-----\r\nAAEC\r\nAw==\r\n-----END X----------BEGIN Y-----\nAA==\n-----END Y-----";
    var it: Iterator = .init(text);
    const a = (try it.next()).?;
    try t.expectEqualStrings("EC PARAMETERS", a.label);
    const b = (try it.next()).?;
    try t.expectEqualStrings("X", b.label);
    var buf: [8]u8 = undefined;
    try t.expectEqualSlices(u8, &.{ 0, 1, 2, 3 }, try b.decode(&buf));
    const c = (try it.next()).?; // on the END line of the previous block
    try t.expectEqualStrings("Y", c.label);
    try t.expectEqual(@as(?Block, null), try it.next());

    for ([_][]const u8{
        "-----BEGIN X-----\nAA==\n-----END Y-----\n", // another label
        "-----BEGIN X-----\nAA==\n", // no END
        "-----BEGIN X-----\nProc-Type: 4,ENCRYPTED\nAA==\n-----END X-----\n", // no empty line after headers
        "-----BEGIN X-----\nAA==\n-----END X---\n", // short dashes
    }) |bad| {
        var it2: Iterator = .init(bad);
        try t.expectError(error.InvalidPem, it2.next());
    }
}

test "iterator: a private key's DER is not walked; PEM behind any other text is" {
    const vectors = @import("vectors.zig");
    var buf: [8192]u8 = undefined;
    for (vectors.cases) |c| {
        // PEM, and PEM with text before it (one that starts like a SEQUENCE).
        var it: Iterator = .init(c.pem);
        const b = (try it.next()).?;
        var lead_buf: [12 * 1024]u8 = undefined;
        for ([_][]const u8{ "key of the test\n", "0\x82\x01\x00\x02\x01\x00\n", "0" }) |lead| {
            const text = try std.fmt.bufPrint(&lead_buf, "{s}{s}", .{ lead, c.pem });
            var lit: Iterator = .init(text);
            try std.testing.expectEqualStrings(b.body, (try lit.next()).?.body);
        }
        // The DER: no block, and the walk already stands at its end. One octet
        // more or less and it is ordinary text again.
        const der = try b.decode(&buf);
        var dit: Iterator = .init(der);
        try std.testing.expectEqual(der.len, dit.pos);
        try std.testing.expectEqual(@as(?Block, null), try dit.next());
        buf[der.len] = 0;
        try std.testing.expectEqual(@as(usize, 0), Iterator.init(buf[0 .. der.len + 1]).pos);
        try std.testing.expectEqual(@as(usize, 0), Iterator.init(der[0 .. der.len - 1]).pos);
    }
}

test "isKeyDer: the header forms, at the lengths where they change" {
    const yes = [_][]const u8{ "\x30\x03\x02\x01\x00", "\x30\x81\x03\x02\x01\x00", "\x30\x84\x00\x00\x00\x03\x02\x01\x00" };
    for (yes) |text| try t.expect(isKeyDer(text));
    const no = [_][]const u8{
        "", "0", "\x30\x03\x02", // too short
        "\x31\x03\x02\x01\x00", // a SET
        "\x30\x80\x02\x01\x00", // indefinite length
        "\x30\x85\x00\x00\x00\x00\x03\x02\x01\x00", // five length octets
        "\x30\x84\x00\x00", // the length runs past the text
        "\x30\x03\x30\x01\x00", // no version first
        "\x30\x03\x02\x02\x00", // a two-octet INTEGER
        "\x30\x04\x02\x01\x00",
        "\x30\x02\x02\x01\x00",
    };
    for (no) |text| try t.expect(!isKeyDer(text));
}

test "tokenMask classifies every byte" {
    for (0..256) |i| {
        const c: u8 = @intCast(i);
        const want = std.ascii.isAlphanumeric(c) or c == '-';
        try t.expectEqual(@as(u8, if (want) 0xff else 0), tokenMask(c));
    }
}

test "iterator: a stray BEGIN is skipped, a one-line PEM with a trailing comment reads" {
    const text = "see -----BEGIN the docs\n-----BEGIN K-----\nAAEC\n-----END K-----\n";
    const b = (try find(text, "K")).?;
    try t.expectEqualStrings("AAEC\n", b.body);
    const one_line = "-----BEGIN K----- AAEC -----END K----- # note: x";
    const o = (try find(one_line, "K")).?;
    try t.expect(!o.isEncrypted());
    var buf: [4]u8 = undefined;
    try t.expectEqualSlices(u8, &.{ 0, 1, 2 }, try o.decode(&buf));
    // A header token holds no blank: a colon after base64 on the line is not a header.
    try t.expect(!startsHeader("AAEC -----END K----- # note: x"));
    try t.expect(startsHeader("Proc-Type: 4,ENCRYPTED\n"));
    try t.expect(!startsHeader(": x\n"));
}

test "block: headers, encryption flag, decode errors" {
    const text = "-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAEC\n-----END EC PRIVATE KEY-----\n";
    const b = (try find(text, "EC PRIVATE KEY")).?;
    try t.expect(b.isEncrypted());
    try t.expectEqualStrings("AAEC\n", b.body);
    const plain = (try find("-----BEGIN K-----\nAAEC\n-----END K-----\n", "K")).?;
    try t.expect(!plain.isEncrypted());
    var one: [2]u8 = undefined;
    try t.expectError(error.NoSpaceLeft, plain.decode(&one));
    const empty = (try find("-----BEGIN K-----\n-----END K-----\n", "K")).?;
    try t.expectError(error.InvalidPem, empty.decode(&one));
    const bad = (try find("-----BEGIN K-----\nAA*C\n-----END K-----\n", "K")).?;
    var four: [4]u8 = undefined;
    try t.expectError(error.InvalidPem, bad.decode(&four));
    try t.expectEqual(@as(?Block, null), try find("-----BEGIN K-----\nAAEC\n-----END K-----\n", "L"));
}

test "encode: openssl's shape, round trip through the iterator, sizes" {
    var der: [100]u8 = undefined;
    for (&der, 0..) |*d, i| d.* = @intCast(i);
    var buf: [256]u8 = undefined;
    for ([_]usize{ 1, 47, 48, 49, 100 }) |n| {
        const pem = try encode(&buf, "PRIVATE KEY", der[0..n]);
        try t.expectEqual(encodedLen("PRIVATE KEY", n), pem.len);
        try t.expect(std.mem.endsWith(u8, pem, "\n-----END PRIVATE KEY-----\n"));
        var lines = std.mem.splitScalar(u8, pem, '\n');
        while (lines.next()) |l| try t.expect(l.len <= 64);
        const b = (try find(pem, "PRIVATE KEY")).?;
        var back: [100]u8 = undefined;
        try t.expectEqualSlices(u8, der[0..n], try b.decode(&back));
    }
    try t.expectError(error.NoSpaceLeft, encode(buf[0..40], "PRIVATE KEY", der[0..10]));
    try t.expectEqual(std.math.maxInt(usize), encodedLen("PRIVATE KEY", std.math.maxInt(usize) - 3));
    try t.expectError(error.InvalidPem, encode(&buf, "A-B", der[0..1]));
    try t.expectError(error.InvalidPem, encode(&buf, "A\nB", der[0..1]));
}

test "startsHeader: the first character of the token counts" {
    try t.expect(!startsHeader("#abc: x\n"));
    try t.expect(!startsHeader("a b: x\n"));
    try t.expect(startsHeader("a-B9: x\n"));
}

test "headers: encode in RFC 1421 order, read back, validate" {
    const der = [_]u8{ 0, 1, 2, 3, 4 };
    var buf: [256]u8 = undefined;
    const hs = [_]Header{
        .{ .name = "DEK-Info", .value = "AES-128-CBC,0011" },
        .{ .name = "Proc-Type", .value = "4,ENCRYPTED" },
        .{ .name = "X-Note", .value = "" },
    };
    const text = try encodeWithHeaders(&buf, "EC PRIVATE KEY", &hs, &der);
    try t.expectEqualStrings("-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011\nX-Note: \n\nAAECAwQ=\n-----END EC PRIVATE KEY-----\n", text);
    try t.expectEqual(encodedLenHeaders("EC PRIVATE KEY", &hs, der.len), text.len);
    const b = (try find(text, "EC PRIVATE KEY")).?;
    try t.expect(b.isEncrypted());
    try t.expectEqualStrings("AES-128-CBC,0011", b.header("DEK-Info").?);
    try t.expectEqualStrings("4,ENCRYPTED", b.header("Proc-Type").?);
    try t.expectEqualStrings("", b.header("X-Note").?);
    try t.expectEqual(@as(?[]const u8, null), b.header("proc-type")); // case-sensitive
    var back: [8]u8 = undefined;
    try t.expectEqualSlices(u8, &der, try b.decode(&back));
    var it = b.headerIterator();
    try t.expectEqualStrings("Proc-Type", it.next().?.name);
    try t.expectEqualStrings("DEK-Info", it.next().?.name);
    try t.expectEqualStrings("X-Note", it.next().?.name);
    try t.expectEqual(@as(?Header, null), it.next());

    // No headers: the plain shape, no blank line.
    try t.expectEqualStrings(try encode(&buf, "K", &der), try encodeWithHeaders(&buf, "K", &.{}, &der));
    // A value is trimmed on the way back; a repeated name is kept in order.
    const dup = [_]Header{ .{ .name = "A", .value = "  x " }, .{ .name = "A", .value = "y" } };
    const dt = try encodeWithHeaders(&buf, "K", &dup, &der);
    const db = (try find(dt, "K")).?;
    try t.expectEqualStrings("x", db.header("A").?);

    try t.expectError(error.InvalidPem, encodeWithHeaders(&buf, "K", &.{.{ .name = "A:B", .value = "x" }}, &der));
    try t.expectError(error.InvalidPem, encodeWithHeaders(&buf, "K", &.{.{ .name = "", .value = "x" }}, &der));
    try t.expectError(error.InvalidPem, encodeWithHeaders(&buf, "K", &.{.{ .name = "A", .value = "x\ny" }}, &der));
    try t.expectError(error.InvalidPem, encodeWithHeaders(&buf, "K", &.{.{ .name = "A", .value = "x\r" }}, &der));
    try t.expectError(error.InvalidPem, encodeWithHeaders(&buf, "K", &.{.{ .name = "A", .value = "x\x00y" }}, &der));
    try t.expectError(error.InvalidPem, encodeWithHeaders(&buf, "K", &.{.{ .name = "A", .value = "\x1b[2J" }}, &der));
    try t.expectError(error.InvalidPem, encodeWithHeaders(&buf, "K", &.{.{ .name = "A", .value = "x\x7f" }}, &der));
    _ = try encodeWithHeaders(&buf, "K", &.{.{ .name = "A", .value = "x\ty" }}, &der);
    try t.expectError(error.NoSpaceLeft, encodeWithHeaders(buf[0..40], "K", &hs, &der));
    const exact = encodedLenHeaders("K", &hs, der.len);
    try t.expectError(error.NoSpaceLeft, encodeWithHeaders(buf[0 .. exact - 1], "K", &hs, &der));
    _ = try encodeWithHeaders(buf[0..exact], "K", &hs, &der);
}

test "headers: iterator corner cases (CRLF, a line without a colon, blanks), prefix names" {
    const b: Block = .{
        .label = "K",
        .body = "",
        .headers = "Proc-Type: 4,ENCRYPTED\r\nnot a header line\r\nDEK-Info:\tAES-128-CBC,00\t \r\nA : spaced\r\n\r\n",
    };
    try t.expectEqualStrings("4,ENCRYPTED", b.header("Proc-Type").?); // the CR is not part of the value
    try t.expectEqualStrings("AES-128-CBC,00", b.header("DEK-Info").?); // blanks and tabs trimmed on both sides
    try t.expectEqualStrings("spaced", b.header("A ").?); // a name is taken as written, up to the colon
    try t.expectEqual(@as(?[]const u8, null), b.header("A"));
    try t.expectEqual(@as(?[]const u8, null), b.header("Proc")); // whole names only
    try t.expectEqual(@as(?[]const u8, null), b.header("DEK-Info-x"));
    var it = b.headerIterator();
    try t.expectEqualStrings("Proc-Type", it.next().?.name);
    try t.expectEqualStrings("DEK-Info", it.next().?.name); // the line without a colon is skipped, not the end
    try t.expectEqualStrings("A ", it.next().?.name);
    try t.expectEqual(@as(?Header, null), it.next());
}

test "headers: a second Proc-Type keeps its place, the first goes first; control bytes" {
    const der = [_]u8{ 0, 1, 2, 3, 4 };
    var buf: [256]u8 = undefined;
    const hs = [_]Header{
        .{ .name = "A", .value = "1" },
        .{ .name = "Proc-Type", .value = "p1" },
        .{ .name = "B", .value = "2" },
        .{ .name = "Proc-Type", .value = "p2" },
    };
    const text = try encodeWithHeaders(&buf, "K", &hs, &der);
    try t.expectEqualStrings("-----BEGIN K-----\nProc-Type: p1\nA: 1\nB: 2\nProc-Type: p2\n\nAAECAwQ=\n-----END K-----\n", text);
    try t.expectEqual(encodedLenHeaders("K", &hs, der.len), text.len);
    // Every printable ASCII byte and a tab are fine in a value; 0x1f and 0x7f are not.
    _ = try encodeWithHeaders(&buf, "K", &.{.{ .name = "A", .value = " x y~\t!" }}, &der);
    try t.expectError(error.InvalidPem, encodeWithHeaders(&buf, "K", &.{.{ .name = "A", .value = "x\x1fy" }}, &der));
    try t.expectError(error.InvalidPem, encodeWithHeaders(&buf, "K", &.{.{ .name = "A", .value = "\x01" }}, &der));
}

test "headers: DEK-Info goes second (after Proc-Type) wherever it stands; a repeat keeps its place" {
    const der = [_]u8{ 0, 1, 2, 3, 4 };
    var buf: [256]u8 = undefined;
    const hs = [_]Header{
        .{ .name = "Comment", .value = "c" },
        .{ .name = "DEK-Info", .value = "d1" },
        .{ .name = "A", .value = "1" },
        .{ .name = "Proc-Type", .value = "p1" },
        .{ .name = "DEK-Info", .value = "d2" },
    };
    const text = try encodeWithHeaders(&buf, "K", &hs, &der);
    try t.expectEqualStrings("-----BEGIN K-----\nProc-Type: p1\nDEK-Info: d1\nComment: c\nA: 1\nDEK-Info: d2\n\nAAECAwQ=\n-----END K-----\n", text);
    try t.expectEqual(encodedLenHeaders("K", &hs, der.len), text.len);
    // Without a Proc-Type, DEK-Info leads.
    const no_pt = [_]Header{ .{ .name = "A", .value = "1" }, .{ .name = "DEK-Info", .value = "d" } };
    try t.expectEqualStrings("-----BEGIN K-----\nDEK-Info: d\nA: 1\n\nAAECAwQ=\n-----END K-----\n", try encodeWithHeaders(&buf, "K", &no_pt, &der));
    // A long value is written on one line, unfolded (as Go and OpenSSL do).
    const long: [100]u8 = @splat('x');
    const lt = try encodeWithHeaders(&buf, "K", &.{.{ .name = "A", .value = &long }}, &der);
    try t.expectEqualStrings(&long, (try find(lt, "K")).?.header("A").?);
}

// mutation 2026-12-15 (isKeyDer delta): a key's DER hides a BEGIN line inside
// it, any other text does not. The text is `<tag> <length> <version> <OCTET
// STRING holding a PEM block>`; the guard looks at the header and the length
// only, so the filler need not be a real key.
const Form = enum { short, l81, l82, l84, l80, l85 };

fn guardText(buf: []u8, tag: u8, form: Form, version: []const u8, body_n: usize, skew: i32) ![]const u8 {
    var pem_buf: [512]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&pem_buf);
    try pw.writeAll("-----BEGIN PRIVATE KEY-----\n");
    try pw.splatByteAll('A', body_n);
    try pw.writeAll("\n-----END PRIVATE KEY-----\n");
    const pem = pw.buffered();
    // content = version, OCTET STRING (DER length minimal), the PEM block
    var content_buf: [600]u8 = undefined;
    var cw: std.Io.Writer = .fixed(&content_buf);
    try cw.writeAll(version);
    try cw.writeByte(0x04);
    if (pem.len < 0x80) {
        try cw.writeByte(@intCast(pem.len));
    } else if (pem.len < 0x100) {
        try cw.writeAll(&.{ 0x81, @intCast(pem.len) });
    } else {
        try cw.writeAll(&.{ 0x82, @intCast(pem.len >> 8), @intCast(pem.len & 0xff) });
    }
    try cw.writeAll(pem);
    const content = cw.buffered();
    const declared: usize = @intCast(@as(i32, @intCast(content.len)) + skew);
    var w: std.Io.Writer = .fixed(buf);
    try w.writeByte(tag);
    switch (form) {
        .short => try w.writeByte(@intCast(declared)),
        .l81 => try w.writeAll(&.{ 0x81, @intCast(declared) }),
        .l82 => try w.writeAll(&.{ 0x82, @intCast(declared >> 8), @intCast(declared & 0xff) }),
        .l84 => try w.writeAll(&.{ 0x84, 0, 0, @intCast(declared >> 8), @intCast(declared & 0xff) }),
        .l80 => try w.writeByte(0x80),
        .l85 => try w.writeAll(&.{ 0x85, 0, 0, 0, @intCast(declared >> 8), @intCast(declared & 0xff) }),
    }
    try w.writeAll(content);
    return w.buffered();
}

test "iterator: a header that is a private key's DER hides an embedded BEGIN line; any other header does not" {
    var buf: [1024]u8 = undefined;
    const v0 = "\x02\x01\x00";
    // Key headers, every length form (X.690 8.1.3): the walk stands at the end.
    const hidden = [_]struct { form: Form, n: usize }{
        .{ .form = .short, .n = 20 }, // content 3 + 2 + 75 = 80 < 128
        .{ .form = .l81, .n = 100 }, // content 3 + 3 + 155 = 161, in 128..255
        .{ .form = .l82, .n = 300 }, // content 3 + 4 + 355 = 362 >= 256
        .{ .form = .l84, .n = 20 }, // four length octets, as the guard allows up to four
    };
    for (hidden) |h| {
        const text = try guardText(&buf, 0x30, h.form, v0, h.n, 0);
        var it: Iterator = .init(text);
        try t.expectEqual(text.len, it.pos);
        try t.expectEqual(@as(?Block, null), try it.next());
    }
    // Not a key header: the same bytes are text with a block in it.
    // content 128 exactly after `30 80`: the indefinite form is no length 128.
    var c80: usize = 0;
    for (0..200) |n| {
        const probe = try guardText(&buf, 0x30, .l80, v0, n, 0);
        if (probe.len - 2 == 0x80) {
            c80 = n;
            break;
        }
    }
    try t.expect(c80 != 0);
    const shown = [_]struct { tag: u8 = 0x30, form: Form, ver: []const u8 = v0, n: usize = 20, skew: i32 = 0 }{
        .{ .form = .short, .tag = 0x31 }, // a SET
        .{ .form = .l80, .n = c80 }, // indefinite length
        .{ .form = .l85 }, // five length octets
        .{ .form = .short, .ver = "\x02\x02\x00\x00" }, // a two-octet INTEGER
        .{ .form = .short, .ver = "\x30\x01\x00" }, // no INTEGER first
        .{ .form = .short, .skew = 1 }, // declared one more than there is
        .{ .form = .short, .skew = -1 }, // declared one less
        .{ .form = .l82, .n = 300, .skew = 1 },
        .{ .form = .l82, .n = 300, .skew = -1 },
    };
    for (shown) |c| {
        const text = try guardText(&buf, c.tag, c.form, c.ver, c.n, c.skew);
        var it: Iterator = .init(text);
        try t.expectEqual(@as(usize, 0), it.pos);
        const b = (try it.next()) orelse return error.TestUnexpectedResult;
        try t.expectEqualStrings("PRIVATE KEY", b.label);
    }
}
