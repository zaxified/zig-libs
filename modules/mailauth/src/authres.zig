// SPDX-License-Identifier: MIT

//! The `Authentication-Results` field (RFC 8601): written from the results of this module and of
//! `dkim`, read, and removed where a message claims to have been checked by us.

const std = @import("std");
const dkim = @import("dkim");
const spf = @import("spf.zig");
const dmarc = @import("dmarc.zig");
const arc = @import("arc.zig");
const names = @import("names.zig");
const Parser = @import("address.zig").Parser;

const Allocator = std.mem.Allocator;

pub const Property = struct {
    /// `smtp`, `header`, `body` or `policy`.
    type: []const u8,
    name: []const u8,
    value: []const u8,
};

/// The result of one method.
pub const Entry = struct {
    /// `spf`, `dkim`, `dmarc`, …
    method: []const u8,
    /// `method/2`. What follows an unknown version may mean something else: leave it out (§2.6).
    version: ?u32 = null,
    result: []const u8,
    reason: ?[]const u8 = null,
    properties: []const Property = &.{},
};

// ── reading ─────────────────────────────────────────────────────────────────

/// Methods of one field, and properties of one method, that `parse` takes.
pub const max_entries = 64;
pub const max_properties = 32;

pub const Parsed = struct {
    /// Who claims to have made the checks. The name alone proves nothing: use a field only when
    /// your own server put it there, which `strip` at the border makes sure of.
    authserv_id: []const u8,
    /// Empty for `none`.
    entries: []const Entry,
    arena: std.heap.ArenaAllocator,

    pub fn deinit(p: *Parsed) void {
        p.arena.deinit();
    }
};

pub const ParseError = Allocator.Error || error{
    Syntax,
    /// A version of the format other than 1: nothing after it can be relied on.
    UnsupportedVersion,
    /// Over `max_entries` or `max_properties`.
    TooMany,
};

/// Reads the value of an `Authentication-Results` field, what follows the colon; folds and a
/// final CRLF may be in it. Values are unquoted and may then hold any character from space on.
/// Caller owns the result.
pub fn parse(gpa: Allocator, value: []const u8) ParseError!Parsed {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();
    var p: Parser = .{ .s = value };
    const id = try readId(&p, a);
    var entries: std.ArrayList(Entry) = .empty;
    var none = false;
    while (p.peek() == ';') {
        p.i += 1;
        try p.skip();
        if (p.peek() == null) break; // a semicolon at the end
        if (none) return error.Syntax;
        const method = try keyword(&p);
        try p.skip();
        if (p.peek() == null and entries.items.len == 0 and names.eql(method, "none")) {
            none = true;
            break;
        }
        var entry: Entry = .{ .method = try a.dupe(u8, method), .result = "" };
        if (p.peek() == '/') {
            p.i += 1;
            try p.skip();
            entry.version = try number(&p);
            try p.skip();
        }
        if (p.peek() != '=') return error.Syntax;
        p.i += 1;
        try p.skip();
        entry.result = try a.dupe(u8, try keyword(&p));
        try p.skip();
        var properties: std.ArrayList(Property) = .empty;
        while (p.peek()) |c| {
            if (c == ';') break;
            const first = try keyword(&p);
            try p.skip();
            switch (p.peek() orelse return error.Syntax) {
                '.' => {
                    p.i += 1;
                    try p.skip();
                    const name = try keyword(&p);
                    try p.skip();
                    if (p.peek() != '=') return error.Syntax;
                    p.i += 1;
                    if (properties.items.len == max_properties) return error.TooMany;
                    try properties.append(a, .{ .type = try a.dupe(u8, first), .name = try a.dupe(u8, name), .value = try readValue(&p, a) });
                },
                '=' => {
                    if (!names.eql(first, "reason") or entry.reason != null) return error.Syntax;
                    p.i += 1;
                    entry.reason = try readValue(&p, a);
                },
                else => return error.Syntax,
            }
            try p.skip();
        }
        entry.properties = properties.items;
        if (entries.items.len == max_entries) return error.TooMany;
        try entries.append(a, entry);
    }
    if (p.peek() != null or (entries.items.len == 0 and !none)) return error.Syntax;
    return .{ .authserv_id = id, .entries = entries.items, .arena = arena };
}

/// The authserv-id and the version, up to the first `;` or the end.
fn readId(p: *Parser, a: Allocator) ParseError![]const u8 {
    const id = try readValue(p, a);
    try p.skip();
    if (p.peek()) |c| if (std.ascii.isDigit(c)) {
        if (try number(p) != 1) return error.UnsupportedVersion;
        try p.skip();
    };
    if (p.peek()) |c| if (c != ';') return error.Syntax;
    return id;
}

fn keyword(p: *Parser) error{Syntax}![]const u8 {
    const start = p.i;
    while (p.peek()) |c| {
        if (!isKeywordByte(c)) break;
        p.i += 1;
    }
    return if (p.i > start) p.s[start..p.i] else error.Syntax;
}

fn isKeywordByte(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-' or c == '_';
}

fn number(p: *Parser) error{Syntax}!u32 {
    const start = p.i;
    while (p.peek()) |c| {
        if (!std.ascii.isDigit(c)) break;
        p.i += 1;
    }
    return std.fmt.parseInt(u32, p.s[start..p.i], 10) catch error.Syntax;
}

/// A value: a quoted string, a bare one, or a quoted local part with `@` and a domain. Bare
/// values are taken as they are found in mail, with `/`, `=`, `+`, `:` and `@` in them.
fn readValue(p: *Parser, a: Allocator) ParseError![]const u8 {
    try p.skip();
    var out: std.ArrayList(u8) = .empty;
    if (p.peek() == '"') {
        const start = p.i;
        var w: std.Io.Writer.Discarding = .init(&.{});
        _ = try p.quoted(&w.writer);
        const buf = try a.alloc(u8, p.i - start);
        var fixed: std.Io.Writer = .fixed(buf);
        p.i = start;
        _ = try p.quoted(&fixed);
        try out.appendSlice(a, fixed.buffered());
        if (p.peek() != '@') return out.items;
    }
    const start = p.i;
    while (p.peek()) |c| {
        if (c <= ' ' or c == 0x7f or std.mem.findScalar(u8, ";()\"", c) != null) break;
        p.i += 1;
    }
    if (p.i == start) return error.Syntax;
    try out.appendSlice(a, p.s[start..p.i]);
    return out.items;
}

// ── removing ────────────────────────────────────────────────────────────────

pub const Claim = enum {
    /// It carries one of our names, or cannot be read far enough to say that it does not, or has
    /// a version nobody knows: a border server must not let it in (§5).
    ours,
    foreign,
};

/// Whom the value of an `Authentication-Results` field claims to come from. `ids` are the
/// authserv-ids of this side of the border; case and a final dot do not matter. A U-label is
/// not compared with its A-label: list both.
pub fn claim(value: []const u8, ids: []const []const u8) Claim {
    var buf: [1024]u8 = undefined;
    var fixed: std.heap.FixedBufferAllocator = .init(&buf);
    var p: Parser = .{ .s = value };
    const id = names.withoutRoot(readId(&p, fixed.allocator()) catch return .ours);
    for (ids) |own| if (names.eql(id, names.withoutRoot(own))) return .ours;
    return .foreign;
}

pub const StripError = Allocator.Error || error{
    /// A CR or LF outside of a CRLF: programs do not agree where a line ends, so nobody can say
    /// which fields there are.
    BareLineBreak,
};

pub const Stripped = struct {
    /// The header section without the removed fields, the rest unchanged.
    header: []u8,
    removed: usize,
    gpa: Allocator,

    pub fn deinit(s: *Stripped) void {
        s.gpa.free(s.header);
        s.* = undefined;
    }
};

/// Removes from `header`, the header section of a message from outside (with or without the empty
/// line that ends it), each `Authentication-Results` field that `claim` calls `ours`. Do this
/// after the DKIM signatures were checked: one of them may cover such a field. Caller owns the
/// result.
pub fn strip(gpa: Allocator, header: []const u8, ids: []const []const u8) StripError!Stripped {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var removed: usize = 0;
    var i: usize = 0;
    while (i < header.len) {
        const start = i;
        while (true) {
            const p = std.mem.findAnyPos(u8, header, i, "\r\n") orelse {
                i = header.len;
                break;
            };
            if (header[p] != '\r' or p + 1 >= header.len or header[p + 1] != '\n') return error.BareLineBreak;
            i = p + 2;
            if (p > start and i < header.len and (header[i] == ' ' or header[i] == '\t')) continue;
            break;
        }
        const field = header[start..i];
        if (std.mem.findScalar(u8, field, ':')) |colon| {
            if (names.eql(std.mem.trim(u8, field[0..colon], " \t\r\n"), Field.name) and claim(field[colon + 1 ..], ids) == .ours) {
                removed += 1;
                continue;
            }
        }
        try out.appendSlice(gpa, field);
    }
    return .{ .header = try out.toOwnedSlice(gpa), .removed = removed, .gpa = gpa };
}

// ── writing ─────────────────────────────────────────────────────────────────

/// A finished field. It goes above all other fields of the message.
pub const Field = struct {
    /// `Authentication-Results: …` with its final CRLF, folded.
    field: []u8,
    gpa: Allocator,

    pub const name = "Authentication-Results";

    /// What follows the colon, without the final CRLF: the value of a header that must be written
    /// unchanged.
    pub fn value(f: Field) []const u8 {
        return f.field[name.len + 1 .. f.field.len - 2];
    }

    pub fn deinit(f: *Field) void {
        f.gpa.free(f.field);
        f.* = undefined;
    }
};

/// Longest single value `Builder.add` takes.
pub const max_value_len = 512;

/// Builds the field. A value that is not a plain word is quoted; one that quoting cannot carry
/// (a control character, a byte over 126) is refused, never passed on.
pub const Builder = struct {
    gpa: Allocator,
    text: std.ArrayList(u8) = .empty,
    column: usize = 0,
    entries: usize = 0,

    pub const AddError = Allocator.Error || error{
        /// A method, result, type or name that is not a keyword, or a value that is empty, over
        /// `max_value_len`, or not printable ASCII. Nothing was added.
        InvalidEntry,
    };

    /// `authserv_id` names this server or its organization: a host name as a rule.
    pub fn init(gpa: Allocator, authserv_id: []const u8) (Allocator.Error || error{InvalidAuthservId})!Builder {
        if (!isValue(authserv_id)) return error.InvalidAuthservId;
        var b: Builder = .{ .gpa = gpa };
        errdefer b.deinit();
        try b.raw(Field.name ++ ": ");
        try b.writeValue(authserv_id, false);
        return b;
    }

    pub fn deinit(b: *Builder) void {
        b.text.deinit(b.gpa);
        b.* = undefined;
    }

    pub fn add(b: *Builder, entry: Entry) AddError!void {
        if (!isKeyword(entry.method) or !isKeyword(entry.result)) return error.InvalidEntry;
        if (entry.reason) |r| if (!isValue(r)) return error.InvalidEntry;
        for (entry.properties) |p| {
            if (!isKeyword(p.type) or !isKeyword(p.name) or !isValue(p.value)) return error.InvalidEntry;
        }
        const len = b.text.items.len;
        errdefer b.text.shrinkRetainingCapacity(len);
        try b.raw(";\r\n\t");
        b.column = 8;
        try b.raw(entry.method);
        if (entry.version) |v| {
            var digits: [12]u8 = undefined;
            try b.raw(std.mem.print(&digits, "/{d}", .{v}) catch unreachable); // 10 digits at most
        }
        try b.raw("=");
        try b.raw(entry.result);
        if (entry.reason) |r| {
            try b.space("reason=".len + r.len + 2);
            try b.raw("reason=");
            try b.writeValue(r, false);
        }
        for (entry.properties) |p| {
            try b.space(p.type.len + p.name.len + p.value.len + 4);
            try b.raw(p.type);
            try b.raw(".");
            try b.raw(p.name);
            try b.raw("=");
            try b.writeValue(p.value, true);
        }
        b.entries += 1;
    }

    /// `spf=…` with the domain checked, without the local part (§2.7.2).
    pub fn addSpf(b: *Builder, r: *const spf.Result) AddError!void {
        const properties = [_]Property{.{
            .type = "smtp",
            .name = if (r.identity == .helo) "helo" else "mailfrom",
            .value = r.domain,
        }};
        try b.add(.{
            .method = "spf",
            .result = @tagName(r.status),
            .reason = if (r.reason == .matched) null else @tagName(r.reason),
            .properties = properties[0..@intFromBool(names.isDomain(r.domain))],
        });
    }

    /// One `dkim=…` for each signature, or `dkim=none`.
    pub fn addDkim(b: *Builder, results: []const dkim.Result) AddError!void {
        if (results.len == 0) return b.add(.{ .method = "dkim", .result = "none" });
        for (results) |*r| {
            var properties: [4]Property = undefined;
            var n: usize = 0;
            const values = [_][2][]const u8{
                .{ "d", r.domain },
                .{ "s", r.selector },
                .{ "a", if (r.algorithm) |alg| alg.name() else "" },
                .{ "i", r.identity }, // the signer's own text: left out when it cannot be carried
            };
            for (values) |v| if (isValue(v[1])) {
                properties[n] = .{ .type = "header", .name = v[0], .value = v[1] };
                n += 1;
            };
            try b.add(.{
                .method = "dkim",
                .result = dkimResult(r),
                .reason = if (r.reason == .none) null else @tagName(r.reason),
                .properties = properties[0..n],
            });
        }
    }

    /// `dmarc=…` with the author domain and, when a policy was found, what its owner asks for.
    pub fn addDmarc(b: *Builder, r: *const dmarc.Result) AddError!void {
        var properties: [2]Property = undefined;
        var n: usize = 0;
        if (names.isDomain(r.author_domain)) {
            properties[n] = .{ .type = "header", .name = "from", .value = r.author_domain };
            n += 1;
        }
        if (r.status == .fail) {
            properties[n] = .{ .type = "policy", .name = "dmarc", .value = @tagName(r.disposition) };
            n += 1;
        }
        try b.add(.{
            .method = "dmarc",
            .result = @tagName(r.status),
            .reason = switch (r.reason) {
                .aligned, .not_aligned, .no_record => null,
                else => @tagName(r.reason),
            },
            .properties = properties[0..n],
        });
    }

    /// `arc=…`, with what broke the chain.
    pub fn addArc(b: *Builder, r: *const arc.Result) AddError!void {
        try b.add(.{
            .method = "arc",
            .result = @tagName(r.status),
            .reason = if (r.status == .fail) @tagName(r.reason) else null,
        });
    }

    /// The field; without an entry it says `none`. Caller owns it, and `deinit` is still due.
    pub fn finish(b: *Builder) Allocator.Error!Field {
        if (b.entries == 0) try b.raw("; none");
        try b.raw("\r\n");
        return .{ .field = try b.text.toOwnedSlice(b.gpa), .gpa = b.gpa };
    }

    fn raw(b: *Builder, s: []const u8) Allocator.Error!void {
        try b.text.appendSlice(b.gpa, s);
        b.column += s.len;
    }

    /// The space before something of `len` bytes, folded when the line would get long.
    fn space(b: *Builder, len: usize) Allocator.Error!void {
        if (b.column + 1 + len <= 78) return b.raw(" ");
        try b.raw("\r\n\t");
        b.column = 8;
    }

    /// `property`: an address and a domain name are written bare, as §2.2 wants them.
    fn writeValue(b: *Builder, s: []const u8, property: bool) Allocator.Error!void {
        const bare = for (s) |c| {
            if (!isTokenByte(c)) break false;
        } else true;
        if (bare or (property and isAddress(s))) return b.raw(s);
        try b.raw("\"");
        for (s) |c| {
            if (c == '"' or c == '\\') try b.raw("\\");
            try b.raw(&.{c});
        }
        try b.raw("\"");
    }
};

fn dkimResult(r: *const dkim.Result) []const u8 {
    return switch (r.status) {
        .pass => "pass",
        .tempfail => "temperror",
        .permfail => switch (r.reason) {
            .body_hash_mismatch, .signature_mismatch => "fail",
            // refused by a rule of ours, not by the signature
            .weak_algorithm, .key_too_small, .from_unsigned_instance, .body_partly_unsigned => "policy",
            .syntax_error, .duplicate_tag, .missing_tag, .unsupported_version, .unsupported_algorithm => "neutral",
            else => "permerror",
        },
    };
}

fn isKeyword(s: []const u8) bool {
    if (s.len == 0 or s.len > 64) return false;
    for (s) |c| if (!isKeywordByte(c)) return false;
    return true;
}

fn isValue(s: []const u8) bool {
    if (s.len == 0 or s.len > max_value_len) return false;
    for (s) |c| if (c < 0x20 or c > 0x7e) return false;
    return true;
}

/// RFC 2045 §5.1 token.
fn isTokenByte(c: u8) bool {
    return c > 0x20 and c < 0x7f and std.mem.findScalar(u8, "()<>@,;:\\\"/[]?=", c) == null;
}

/// `local@domain` or `@domain` of characters nothing else gives a meaning to.
fn isAddress(s: []const u8) bool {
    const at = std.mem.findScalar(u8, s, '@') orelse return false;
    if (at > 0 and (s[0] == '.' or s[at - 1] == '.')) return false;
    for (s[0..at], 0..) |c, i| {
        if (!isTokenByte(c) or (c == '.' and s[i + 1] == '.')) return false;
    }
    return names.isDomain(s[at + 1 ..]);
}
