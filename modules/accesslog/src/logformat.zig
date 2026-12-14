// SPDX-License-Identifier: MIT

//! logformat.zig -- `LogFormat`, a user-defined line layout in the style of
//! Apache `mod_log_config` (httpd 2.4 documentation).
//!
//! ```zig
//! const clf = comptime accesslog.LogFormat.comptimeParse("%h %l %u %t \"%r\" %>s %b");
//! try clf.write(entry, w); // one LF-terminated line
//! const f = try accesslog.LogFormat.parse(operator_supplied_template);
//! ```
//!
//! Parsed once into a fixed array of items (no allocator, `max_items` = 64);
//! `write` is a loop over them. Literal text is **borrowed from the template**
//! (it must outlive the `LogFormat`; a comptime template always does).
//!
//! ## Directives
//!
//! | directive | prints |
//! |---|---|
//! | `%h` | remote host (`Entry.remote_addr` without its port, IPv6 bare); `-` when null |
//! | `%l` | always `-` (RFC 1413 identity) |
//! | `%u` | `Entry.user`, delimiter-escaped exactly as in Combined; `-` when null |
//! | `%t` | `[` + `Entry.time_formatted` (or the raw `timestamp_ns`) + `]` -- brackets included, as in Apache |
//! | `%r` | request line `METHOD TARGET PROTOCOL` |
//! | `%s`, `%>s` | status (there is only one status, so both are the same) |
//! | `%b` | response bytes; `-` when unknown (`0` prints `0`, as `writeCombined` does -- Apache itself prints `-` for 0) |
//! | `%B` | response bytes; `0` when unknown |
//! | `%D` | latency in microseconds (truncated); `-` when not timed |
//! | `%T` | latency in whole seconds (truncated); `-` when not timed |
//! | `%{ms}T`, `%{us}T`, `%{s}T` | latency in milli-, microseconds or seconds (truncated; Apache 2.4.13's units); `-` when not timed |
//! | `%m` | method |
//! | `%U` | target up to (not including) the first `?` |
//! | `%q` | the rest of the target from the first `?` (query with the `?`), empty when none |
//! | `%H` | protocol |
//! | `%%` | a literal `%` |
//! | `%{Name}i` | that request header (name case-insensitive); `-` when absent. `Referer` and `User-Agent` come from `Entry.referer` / `Entry.user_agent`, any other name from the first match in `Entry.request_headers` (`Logger.request_headers` fills it) |
//! | `%{Name}o` | that response header from `Entry.response_headers` (`Logger.response_headers` fills it); `-` when absent |
//! | `%{format}t` | the request time, Apache `mod_log_config` style, no brackets: a strftime format (`%{%d/%b/%Y:%H:%M:%S %z}t`) or `sec`, `msec`, `usec`, `msec_frac`, `usec_frac`; an optional `begin:` (default) or `end:` prefix picks the request start or start + `latency_ns`. See `timefmt.zig` for the supported directives |
//! | `%{key}x` | the `Entry.extra` field `key` (first one with that exact key); `-` when absent |
//!
//! `%{Name}i` prints the first `Entry.request_headers` field of that name
//! (case-insensitive; `-` when absent), escaped like every value; a name
//! outside the `Field` key grammar is `error.BadHeaderName`. `%{Name}o` prints
//! the first `Entry.response_headers` field of that name (case-insensitive;
//! `-` when absent), escaped like every value; a name outside the `Field` key
//! grammar is `error.BadHeaderName`. `%<s`, status conditions (`%200h`) and every other directive are `error.UnknownDirective`.
//!
//! ## Safety
//!
//! The template is trusted configuration; the values are not. Every value goes
//! through the Combined escaper (`root.writeClfEscaped`: `"` and `\` backslash
//! escaped, control bytes and `]` as `\xHH`), so no value can add a line or
//! break out of a quote the template put around it. The template itself may
//! not contain a control byte (`error.ControlByteInLiteral`): the one `\n` of
//! a record is the terminator `write` appends. A template that does not quote
//! a field (`%r` bare) is the operator's choice; the escaper still hex-escapes
//! `"` and `\` there, but cannot protect a delimiter the template invented
//! (a space) -- quote what can hold spaces, as Apache's own formats do.

const std = @import("std");
const root = @import("root.zig");
const timefmt = @import("timefmt.zig");
const Entry = root.Entry;

pub const LogFormat = struct {
    /// Most items (literal runs + directives) one template may have.
    pub const max_items = 64;

    pub const Error = error{
        /// A `%` followed by something that is not a supported directive.
        UnknownDirective,
        /// `%` at the end, `%>` without `s`, or `%{name` without `}x`-style tail.
        UnterminatedDirective,
        /// `%{}i`, `%{}x`.
        EmptyName,
        /// Kept for source compatibility; no longer returned (`%{Name}i`
        /// is supported for any header since 2026-11-17).
        UnsupportedHeader,
        /// Kept for source compatibility; no longer returned (`%{Name}o` is
        /// supported since 2026-11-06).
        ResponseHeadersUnavailable,
        /// `%{format}t` with a strftime directive that is unsupported or
        /// incomplete, or a format over `timefmt.max_format_len` bytes.
        BadTimeFormat,
        /// `%{Name}i` / `%{Name}o` with a name outside the `Entry.Field` key grammar.
        BadHeaderName,
        /// `%{key}x` with a key that is not a valid `Entry.extra` key.
        BadExtraKey,
        /// A control byte (0x00-0x1F, 0x7F) in the template's literal text.
        ControlByteInLiteral,
        /// More than `max_items` items.
        TooManyItems,
    };

    const Kind = enum {
        literal,
        host,
        logname,
        user,
        time,
        request_line,
        status,
        bytes_dash,
        bytes_zero,
        micros,
        millis,
        seconds,
        referer,
        user_agent,
        method,
        path,
        query,
        protocol,
        extra,
        response_header,
        request_header,
        time_spec,
    };

    const Item = struct {
        kind: Kind,
        /// `.literal`: the text; `.extra`: the key; unused otherwise.
        text: []const u8 = "",
        /// `.time_spec`: the parsed `%{...}t`.
        time: timefmt.Spec = .{ .mode = .sec, .end = false },
    };

    items: [max_items]Item = undefined,
    len: usize = 0,

    /// Parse `template`. See the module doc for the directive set.
    pub fn parse(template: []const u8) Error!LogFormat {
        var f: LogFormat = .{};
        var lit_start: usize = 0;
        var i: usize = 0;
        while (i < template.len) {
            if (template[i] != '%') {
                if (template[i] < 0x20 or template[i] == 0x7F) return error.ControlByteInLiteral;
                i += 1;
                continue;
            }
            if (i > lit_start) try f.push(.{ .kind = .literal, .text = template[lit_start..i] });
            i += 1;
            if (i >= template.len) return error.UnterminatedDirective;
            const c = template[i];
            i += 1;
            const item: Item = switch (c) {
                '%' => .{ .kind = .literal, .text = "%" },
                'h' => .{ .kind = .host },
                'l' => .{ .kind = .logname },
                'u' => .{ .kind = .user },
                't' => .{ .kind = .time },
                'r' => .{ .kind = .request_line },
                's' => .{ .kind = .status },
                'b' => .{ .kind = .bytes_dash },
                'B' => .{ .kind = .bytes_zero },
                'D' => .{ .kind = .micros },
                'T' => .{ .kind = .seconds },
                'm' => .{ .kind = .method },
                'U' => .{ .kind = .path },
                'q' => .{ .kind = .query },
                'H' => .{ .kind = .protocol },
                '>' => blk: {
                    if (i >= template.len) return error.UnterminatedDirective;
                    if (template[i] != 's') return error.UnknownDirective;
                    i += 1;
                    break :blk .{ .kind = .status };
                },
                '{' => blk: {
                    const close = std.mem.findScalarPos(u8, template, i, '}') orelse
                        return error.UnterminatedDirective;
                    const name = template[i..close];
                    if (close + 1 >= template.len) return error.UnterminatedDirective;
                    const letter = template[close + 1];
                    i = close + 2;
                    if (name.len == 0) return error.EmptyName;
                    break :blk switch (letter) {
                        'i' => if (std.ascii.eqlIgnoreCase(name, "Referer"))
                            Item{ .kind = .referer }
                        else if (std.ascii.eqlIgnoreCase(name, "User-Agent"))
                            Item{ .kind = .user_agent }
                        else if (root.isValidExtraKey(name))
                            Item{ .kind = .request_header, .text = name }
                        else
                            return error.BadHeaderName,
                        't' => Item{ .kind = .time_spec, .time = try timefmt.parseSpec(name) },
                        'o' => if (root.isValidExtraKey(name))
                            Item{ .kind = .response_header, .text = name }
                        else
                            return error.BadHeaderName,
                        // Apache: exactly these three, lowercase.
                        'T' => if (std.mem.eql(u8, name, "ms"))
                            Item{ .kind = .millis }
                        else if (std.mem.eql(u8, name, "us"))
                            Item{ .kind = .micros }
                        else if (std.mem.eql(u8, name, "s"))
                            Item{ .kind = .seconds }
                        else
                            return error.UnknownDirective,
                        'x' => if (root.isValidExtraKey(name))
                            Item{ .kind = .extra, .text = name }
                        else
                            return error.BadExtraKey,
                        else => return error.UnknownDirective,
                    };
                },
                else => return error.UnknownDirective,
            };
            try f.push(item);
            lit_start = i;
        }
        if (i > lit_start) try f.push(.{ .kind = .literal, .text = template[lit_start..i] });
        return f;
    }

    /// `parse` at compile time; a bad template is a compile error carrying the
    /// parse error's name.
    pub fn comptimeParse(comptime template: []const u8) LogFormat {
        return comptime parse(template) catch |e| @compileError("accesslog.LogFormat: " ++ @errorName(e) ++ " in template \"" ++ template ++ "\"");
    }

    fn push(f: *LogFormat, item: Item) Error!void {
        if (f.len == max_items) return error.TooManyItems;
        f.items[f.len] = item;
        f.len += 1;
    }

    /// Render `entry` as one line (the template, then `\n`).
    pub fn write(f: *const LogFormat, entry: Entry, w: *std.Io.Writer) std.Io.Writer.Error!void {
        for (f.items[0..f.len]) |item| switch (item.kind) {
            .literal => try w.writeAll(item.text),
            .host => try root.writeClfHost(w, entry.remote_addr),
            .logname => try w.writeByte('-'),
            .user => try root.writeClfUser(w, entry.user),
            .time => {
                try w.writeByte('[');
                try root.writeClfTime(w, entry);
                try w.writeByte(']');
            },
            .request_line => {
                try root.writeClfEscaped(w, entry.method);
                try w.writeByte(' ');
                try root.writeClfEscaped(w, entry.target);
                try w.writeByte(' ');
                try root.writeClfEscaped(w, entry.protocol);
            },
            .status => try w.print("{d}", .{entry.status}),
            .bytes_dash => if (entry.response_bytes) |b| try w.print("{d}", .{b}) else try w.writeByte('-'),
            .bytes_zero => try w.print("{d}", .{entry.response_bytes orelse 0}),
            .micros => if (entry.latency_ns) |n| try w.print("{d}", .{n / std.time.ns_per_us}) else try w.writeByte('-'),
            .millis => if (entry.latency_ns) |n| try w.print("{d}", .{n / std.time.ns_per_ms}) else try w.writeByte('-'),
            .seconds => if (entry.latency_ns) |n| try w.print("{d}", .{n / std.time.ns_per_s}) else try w.writeByte('-'),
            .referer => try writeOpt(w, entry.referer),
            .user_agent => try writeOpt(w, entry.user_agent),
            .method => try root.writeClfEscaped(w, entry.method),
            .path => {
                const q = std.mem.findScalar(u8, entry.target, '?') orelse entry.target.len;
                try root.writeClfEscaped(w, entry.target[0..q]);
            },
            .query => {
                const q = std.mem.findScalar(u8, entry.target, '?') orelse entry.target.len;
                try root.writeClfEscaped(w, entry.target[q..]);
            },
            .protocol => try root.writeClfEscaped(w, entry.protocol),
            .extra => {
                var tb: [root.Field.max_text_len]u8 = undefined;
                try writeOpt(w, root.extraText(entry.extra, item.text, &tb));
            },
            .time_spec => try timefmt.write(w, item.time, entry),
            .response_header => try writeOpt(w, headerValue(entry.response_headers, item.text)),
            .request_header => try writeOpt(w, headerValue(entry.request_headers, item.text)),
        };
        try w.writeByte('\n');
    }
};

fn headerValue(headers: []const root.Field, name: []const u8) ?[]const u8 {
    for (headers) |h| if (std.ascii.eqlIgnoreCase(h.key, name)) return h.value;
    return null;
}

fn writeOpt(w: *std.Io.Writer, v: ?[]const u8) std.Io.Writer.Error!void {
    if (v) |s| try root.writeClfEscaped(w, s) else try w.writeByte('-');
}

// ── tests: the parser. Equivalence with writeCombined is in root.zig ─────────

const testing = std.testing;

fn render(f: *const LogFormat, e: Entry, buf: []u8) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try f.write(e, &w);
    return w.buffered();
}

const sample: Entry = .{
    .timestamp_ns = 7,
    .time_formatted = "22/Jul/2026:10:00:00 +0000",
    .remote_addr = "[2001:db8::1]:443",
    .method = "POST",
    .target = "/a/b?x=1&y=2",
    .protocol = "HTTP/1.0",
    .status = 201,
    .response_bytes = 0,
    .latency_ns = 2_345_678_901,
    .user_agent = "ua",
    .extra = &.{.{ .key = "tenant", .value = "acme" }},
};

test "LogFormat: every directive, exact bytes" {
    var buf: [512]u8 = undefined;
    const all = comptime LogFormat.comptimeParse("h=%h l=%l u=%u t=%t r=%r s=%s S=%>s b=%b B=%B D=%D T=%T m=%m U=%U q=%q H=%H %% UA=%{user-agent}i R=%{REFERER}i x=%{tenant}x n=%{nope}x");
    try testing.expectEqualStrings(
        "h=2001:db8::1 l=- u=- t=[22/Jul/2026:10:00:00 +0000] r=POST /a/b?x=1&y=2 HTTP/1.0 s=201 S=201 b=0 B=0 D=2345678 T=2 m=POST U=/a/b q=?x=1&y=2 H=HTTP/1.0 % UA=ua R=- x=acme n=-\n",
        try render(&all, sample, &buf),
    );
    // Unknown latency / bytes / no query / no time_formatted.
    var e = sample;
    e.latency_ns = null;
    e.response_bytes = null;
    e.target = "/p";
    e.time_formatted = null;
    const f = try LogFormat.parse("%D|%T|%b|%B|%q|%U|%t");
    try testing.expectEqualStrings("-|-|-|0||/p|[7]\n", try render(&f, e, &buf));
}

test "LogFormat: %{key}x prints a typed extra field as plain text" {
    var buf: [128]u8 = undefined;
    var e = sample;
    e.extra = &.{ root.Field.uint("n", 512), root.Field.float("f", 0.25), root.Field.boolean("b", true) };
    const f = comptime LogFormat.comptimeParse("%{n}x %{f}x %{b}x %{nope}x");
    try testing.expectEqualStrings("512 0.25 true -\n", try render(&f, e, &buf));
}

test "LogFormat: %{UNIT}T in ms, us and s (Apache 2.4.13)" {
    var buf: [128]u8 = undefined;
    const f = comptime LogFormat.comptimeParse("%{ms}T %{us}T %{s}T");
    try testing.expectEqualStrings("2345 2345678 2\n", try render(&f, sample, &buf));
    var e = sample;
    e.latency_ns = null;
    try testing.expectEqualStrings("- - -\n", try render(&f, e, &buf));
    e.latency_ns = 999_999;
    try testing.expectEqualStrings("0 999 0\n", try render(&f, e, &buf));
    for ([_][]const u8{ "%{MS}T", "%{ns}T", "%{m}T", "%{msec}T" }) |t|
        try testing.expectError(error.UnknownDirective, LogFormat.parse(t));
    try testing.expectError(error.EmptyName, LogFormat.parse("%{}T"));
}

test "LogFormat: %{UNIT}T delta audit — unit spelling, truncation edges, huge durations" {
    var buf: [128]u8 = undefined;
    // Case and padding matter for every unit, not only ms.
    for ([_][]const u8{ "%{US}T", "%{S}T", "%{Ms}T", "%{mS}T", "%{ ms}T", "%{ms }T", "%{s}D", "%{ms}D", "%{ms}" }) |t| {
        const got = LogFormat.parse(t);
        if (got) |_| return error.TestUnexpectedResult else |e| {
            try testing.expect(e == error.UnknownDirective or e == error.UnterminatedDirective);
        }
    }
    try testing.expectError(error.UnterminatedDirective, LogFormat.parse("%{ms"));
    try testing.expectError(error.UnterminatedDirective, LogFormat.parse("%{ms}"));
    try testing.expectError(error.UnterminatedDirective, LogFormat.parse("%{"));
    // `%{us}T` is `%D`, `%{s}T` is `%T`, byte for byte, at every edge.
    const f = comptime LogFormat.comptimeParse("%{ms}T|%{us}T|%{s}T|%D|%T");
    const edges = [_]u64{ 0, 1, 999, 1_000, 999_999, 1_000_000, 999_999_999, 1_000_000_000, 1_999_999_999, std.math.maxInt(u64) };
    const want = [_][]const u8{
        "0|0|0|0|0\n",
        "0|0|0|0|0\n",
        "0|0|0|0|0\n",
        "0|1|0|1|0\n",
        "0|999|0|999|0\n",
        "1|1000|0|1000|0\n",
        "999|999999|0|999999|0\n",
        "1000|1000000|1|1000000|1\n",
        "1999|1999999|1|1999999|1\n",
        "18446744073709|18446744073709551|18446744073|18446744073709551|18446744073\n",
    };
    for (edges, want) |ns, w| {
        var e = sample;
        e.latency_ns = ns;
        try testing.expectEqualStrings(w, try render(&f, e, &buf));
        // The run-time parser agrees with the comptime one.
        const g = try LogFormat.parse("%{ms}T|%{us}T|%{s}T|%D|%T");
        try testing.expectEqualStrings(w, try render(&g, e, &buf));
    }
}

test "LogFormat: %{format}t, begin:/end: and the keywords" {
    var buf: [256]u8 = undefined;
    const f = comptime LogFormat.comptimeParse("[%{%d/%b/%Y:%H:%M:%S %z}t] %{end:%T}t %{sec}t.%{msec_frac}t %{end:usec}t");
    var e = sample;
    e.timestamp_ns = 1_793_973_909_123_456_789;
    e.latency_ns = 2_000_000_000;
    try testing.expectEqualStrings(
        "[06/Nov/2026:14:05:09 +0000] 14:05:11 1793973909.123 1793973911123456\n",
        try render(&f, e, &buf),
    );
    e.utc_offset_min = 60;
    try testing.expectEqualStrings("[06/Nov/2026:15:05:09 +0100] 15:05:11 1793973909.123 1793973911123456\n", try render(&f, e, &buf));
    // not timed: end == begin
    e.latency_ns = null;
    try testing.expectEqualStrings("15:05:09\n", try render(&(try LogFormat.parse("%{end:%T}t")), e, &buf));
}

test "LogFormat: %{Name}o prints the response header, case-insensitive, escaped" {
    var buf: [256]u8 = undefined;
    const f = comptime LogFormat.comptimeParse("\"%{Content-Type}o\" %{location}o %{X-Missing}o");
    var e = sample;
    try testing.expectEqualStrings("\"-\" - -\n", try render(&f, e, &buf));
    e.response_headers = &.{
        .{ .key = "content-type", .value = "text/html\"\r\nforged" },
        .{ .key = "Location", .value = "/x" },
        .{ .key = "LOCATION", .value = "/second" },
    };
    const out = try render(&f, e, &buf);
    try testing.expectEqualStrings("\"text/html\\\"\\x0d\\x0aforged\" /x -\n", out);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "\n"));
}

test "LogFormat: %{Name}i prints any request header, case-insensitive, first match, escaped" {
    var buf: [256]u8 = undefined;
    const f = comptime LogFormat.comptimeParse("\"%{X-Forwarded-For}i\" %{cookie}i %{X-Missing}i %{Referer}i %{USER-AGENT}i");
    var e = sample;
    try testing.expectEqualStrings("\"-\" - - - ua\n", try render(&f, e, &buf));
    e.referer = "http://r/";
    e.request_headers = &.{
        .{ .key = "x-forwarded-for", .value = "1.2.3.4\"\r\nforged" },
        .{ .key = "Cookie", .value = "a=b" },
        .{ .key = "COOKIE", .value = "second" },
    };
    const out = try render(&f, e, &buf);
    try testing.expectEqualStrings("\"1.2.3.4\\\"\\x0d\\x0aforged\" a=b - http://r/ ua\n", out);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "\n"));
    // Referer / User-Agent are never taken from request_headers.
    e.referer = null;
    e.request_headers = &.{.{ .key = "Referer", .value = "x" }};
    try testing.expectEqualStrings("\"-\" - - - ua\n", try render(&f, e, &buf));
}

test "LogFormat: parse errors are typed, one per class" {
    const E = LogFormat.Error;
    try testing.expectError(E.UnknownDirective, LogFormat.parse("%Z"));
    try testing.expectError(E.UnknownDirective, LogFormat.parse("%<s"));
    try testing.expectError(E.UnknownDirective, LogFormat.parse("%200h"));
    try testing.expectError(E.UnknownDirective, LogFormat.parse("%>x"));
    try testing.expectError(E.BadTimeFormat, LogFormat.parse("%{%Q}t"));
    try testing.expectError(E.EmptyName, LogFormat.parse("%{end:}t"));
    try testing.expectError(E.ControlByteInLiteral, LogFormat.parse("%{a\tb}t"));
    try testing.expectError(E.UnterminatedDirective, LogFormat.parse("abc%"));
    try testing.expectError(E.UnterminatedDirective, LogFormat.parse("%>"));
    try testing.expectError(E.UnterminatedDirective, LogFormat.parse("%{Referer"));
    try testing.expectError(E.UnterminatedDirective, LogFormat.parse("%{Referer}"));
    try testing.expectError(E.EmptyName, LogFormat.parse("%{}i"));
    try testing.expectError(E.BadHeaderName, LogFormat.parse("%{Content Type}i"));
    _ = try LogFormat.parse("%{Cookie}i");
    try testing.expectError(E.BadHeaderName, LogFormat.parse("%{Content Type}o"));
    try testing.expectError(E.EmptyName, LogFormat.parse("%{}o"));
    try testing.expectError(E.BadExtraKey, LogFormat.parse("%{a b}x"));
    try testing.expectError(E.BadExtraKey, LogFormat.parse("%{a\"b}x"));
    try testing.expectError(E.ControlByteInLiteral, LogFormat.parse("a\nb"));
    try testing.expectError(E.ControlByteInLiteral, LogFormat.parse("a\x7fb"));
    try testing.expectError(E.TooManyItems, LogFormat.parse(strRepeat("%h", LogFormat.max_items + 1)));
    // Exactly max_items is fine (positive control for the bound).
    _ = try LogFormat.parse(strRepeat("%h", LogFormat.max_items));
}

test "LogFormat: a crafted value cannot add a line or leave its quotes" {
    var buf: [512]u8 = undefined;
    const f = comptime LogFormat.comptimeParse("\"%{Referer}i\" \"%{key}x\" \"%U\"");
    var e = sample;
    e.referer = "r\" 200\r\nforged";
    e.target = "/p\n?q";
    e.extra = &.{.{ .key = "key", .value = "v\"\x00" }};
    const out = try render(&f, e, &buf);
    try testing.expectEqualStrings("\"r\\\" 200\\x0d\\x0aforged\" \"v\\\"\\x00\" \"/p\\x0a\"\n", out);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "\n"));
}

// ── audit 2026-10-25 (axis A1): every directive and the parser's edges, parsed at run time ──

fn expectLine(template: []const u8, e: Entry, want: []const u8) !void {
    var buf: [512]u8 = undefined;
    const f = try LogFormat.parse(template);
    try testing.expectEqualStrings(want, try render(&f, e, &buf));
}

test "LogFormat: each directive alone between literals, exact bytes (run-time parse)" {
    var e = sample;
    try expectLine("<%h>", e, "<2001:db8::1>\n");
    try expectLine("<%l>", e, "<->\n");
    try expectLine("<%u>", e, "<->\n");
    try expectLine("<%t>", e, "<[22/Jul/2026:10:00:00 +0000]>\n");
    try expectLine("<%r>", e, "<POST /a/b?x=1&y=2 HTTP/1.0>\n");
    try expectLine("<%s>", e, "<201>\n");
    try expectLine("<%>s>", e, "<201>\n");
    try expectLine("%>ss", e, "201s\n"); // the 's' of '%>s' is consumed, the next one is a literal
    try expectLine("<%b>", e, "<0>\n");
    try expectLine("<%B>", e, "<0>\n");
    try expectLine("<%D>", e, "<2345678>\n");
    try expectLine("<%T>", e, "<2>\n");
    try expectLine("<%m>", e, "<POST>\n");
    try expectLine("<%U>", e, "</a/b>\n");
    try expectLine("<%q>", e, "<?x=1&y=2>\n");
    try expectLine("<%H>", e, "<HTTP/1.0>\n");
    try expectLine("<%%>", e, "<%>\n");
    try expectLine("%%%%", e, "%%\n");
    try expectLine("<%{Referer}i>", e, "<->\n");
    try expectLine("<%{User-Agent}i>", e, "<ua>\n");
    try expectLine("<%{referer}i|%{USER-AGENT}i>", e, "<-|ua>\n"); // names are case-insensitive
    try expectLine("<%{tenant}x>", e, "<acme>\n");
    try expectLine("<%{Tenant}x>", e, "<->\n"); // %{key}x is an exact match
    try expectLine("x %s y", e, "x 201 y\n"); // trailing literal kept
    try expectLine("\xc3\xa9 %s", e, "\xc3\xa9 201\n"); // non-ASCII literal text is the operator's
    try expectLine("", e, "\n");

    e.user = "bob";
    e.referer = "http://r/";
    e.time_formatted = null;
    e.remote_addr = null;
    e.response_bytes = null;
    e.latency_ns = null;
    e.extra = &.{ .{ .key = "k", .value = "first" }, .{ .key = "k", .value = "second" } };
    try expectLine("<%u|%{Referer}i|%{User-Agent}i>", e, "<bob|http://r/|ua>\n");
    try expectLine("<%t|%h|%b|%B|%D|%T>", e, "<[7]|-|-|0|-|->\n");
    try expectLine("<%{k}x>", e, "<first>\n"); // the first of two equal keys
}

test "LogFormat: parse edges -- control bytes in the literal, directive tails, item bound" {
    const E = LogFormat.Error;
    // Every control byte is refused in the literal text, DEL too; space and non-ASCII are not.
    for (0..256) |b| {
        const c: u8 = @intCast(b);
        const t = [_]u8{ 'a', c, 'b' };
        if (c < 0x20 or c == 0x7F) {
            try testing.expectError(E.ControlByteInLiteral, LogFormat.parse(&t));
        } else if (c != '%') {
            _ = try LogFormat.parse(&t);
        }
    }
    // A control byte in the literal AFTER a directive is still caught.
    try testing.expectError(E.ControlByteInLiteral, LogFormat.parse("%h\x1f"));
    try testing.expectError(E.ControlByteInLiteral, LogFormat.parse("%{tenant}x\n"));
    // Directive tails: exactly the letter after '}' is consumed.
    var buf: [128]u8 = undefined;
    const f = try LogFormat.parse("%{Referer}ix%{tenant}xy");
    try testing.expectEqualStrings("-x" ++ "acme" ++ "y\n", try render(&f, sample, &buf));
    try testing.expectError(E.UnterminatedDirective, LogFormat.parse("%{tenant}"));
    try testing.expectError(E.UnterminatedDirective, LogFormat.parse("%{"));
    try testing.expectError(E.UnknownDirective, LogFormat.parse("%{tenant}y"));
    try testing.expectError(E.UnknownDirective, LogFormat.parse("%>z"));
    try testing.expectError(E.EmptyName, LogFormat.parse("%{}x"));
    _ = try LogFormat.parse("%{Referer}o");
    _ = try LogFormat.parse("%{Referer2}i");
    try testing.expectError(E.BadHeaderName, LogFormat.parse("%{Referer 2}i"));
    try testing.expectError(E.BadExtraKey, LogFormat.parse("%{a=b}x"));
    // Literal runs count as items: 32 (literal + directive) pairs fit, a 33rd does not.
    _ = try LogFormat.parse(strRepeat("a%h", LogFormat.max_items / 2));
    try testing.expectError(E.TooManyItems, LogFormat.parse(strRepeat("a%h", LogFormat.max_items / 2) ++ "z"));
    _ = try LogFormat.parse(strRepeat("%h", LogFormat.max_items - 1) ++ "z");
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

test "mutation 2026-11-07: %l is always -, also when a user is known (it is not %u)" {
    var e = sample;
    e.user = "bob";
    try expectLine("<%l|%u>", e, "<-|bob>\n");
}
