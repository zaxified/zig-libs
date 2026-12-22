// SPDX-License-Identifier: MIT

//! Text to typed tree: a lexer after PostgreSQL's rules (operator runs,
//! quoted identifiers, `E''`), a precedence parser after its operator table
//! and the part of its type resolution the subset needs.

const std = @import("std");
const Allocator = std.mem.Allocator;
const BigDecimal = @import("decimal").BigDecimal;
const ast = @import("ast.zig");
const eval = @import("eval.zig");
const are = @import("are.zig");
const jsonb = @import("jsonb.zig");
const arrays = @import("array.zig");
const Node = ast.Node;
const Type = ast.Type;

pub const Error = error{
    /// Not an expression PostgreSQL would read.
    Syntax,
    /// PostgreSQL may read it, this module does not.
    Unsupported,
    UnknownColumn,
    /// Types no operator or function of the subset takes together.
    TypeMismatch,
    /// A literal that is no value of the type it has to have.
    InvalidLiteral,
    /// Nested or chained deeper than `max_depth`.
    TooDeep,
    OutOfMemory,
};

/// Where and why `compile` refused a text.
pub const Diagnostic = struct {
    /// Byte offset of the token the parser stood at.
    offset: usize = 0,
    /// A short reason in English; "" when the error says it all.
    reason: []const u8 = "",
};

pub const max_depth = 250;

/// Why an `ARRAY[…]` beside another array is refused.
pub const maybe_varchar = "an ARRAY of a column that may be a character varying: cast it to the type of the other array";

/// Why an order of texts is refused.
pub const text_order = "the order of texts depends on the collation";

const Token = struct {
    kind: Kind,
    /// Identifier (folded or unquoted), string contents, number or operator.
    text: []const u8,
    at: usize,

    const Kind = enum { end, ident, quoted, string, number, op, lparen, rparen, lbracket, rbracket, comma, typecast, colon };
};

/// Words that cannot be a column name without quotes (the reserved ones of
/// PostgreSQL's keyword table an expression can meet).
const reserved: std.StaticStringMap(void) = .initComptime(.{
    .{"all"},         .{"analyse"},      .{"analyze"},         .{"and"},          .{"any"},            .{"array"},             .{"as"},           .{"asc"},
    .{"asymmetric"},  .{"both"},         .{"case"},            .{"cast"},         .{"check"},          .{"collate"},           .{"column"},       .{"constraint"},
    .{"create"},      .{"current_date"}, .{"current_catalog"}, .{"current_role"}, .{"current_time"},   .{"current_timestamp"}, .{"current_user"}, .{"default"},
    .{"deferrable"},  .{"desc"},         .{"distinct"},        .{"do"},           .{"else"},           .{"end"},               .{"except"},       .{"false"},
    .{"fetch"},       .{"for"},          .{"foreign"},         .{"from"},         .{"grant"},          .{"group"},             .{"having"},       .{"in"},
    .{"initially"},   .{"intersect"},    .{"into"},            .{"lateral"},      .{"leading"},        .{"limit"},             .{"localtime"},    .{"localtimestamp"},
    .{"not"},         .{"null"},         .{"offset"},          .{"on"},           .{"only"},           .{"or"},                .{"order"},        .{"placing"},
    .{"primary"},     .{"references"},   .{"returning"},       .{"select"},       .{"session_user"},   .{"some"},              .{"symmetric"},    .{"system_user"},
    .{"table"},       .{"then"},         .{"to"},              .{"trailing"},     .{"true"},           .{"union"},             .{"unique"},       .{"user"},
    .{"using"},       .{"variadic"},     .{"when"},            .{"where"},        .{"window"},         .{"with"},              .{"collation"},    .{"concurrently"},
    .{"cross"},       .{"freeze"},       .{"full"},            .{"ilike"},        .{"inner"},          .{"is"},                .{"isnull"},       .{"join"},
    .{"left"},        .{"like"},         .{"natural"},         .{"notnull"},      .{"outer"},          .{"overlaps"},          .{"right"},        .{"similar"},
    .{"tablesample"}, .{"verbose"},      .{"authorization"},   .{"binary"},       .{"current_schema"},
});

/// Binding powers, loosest first (PostgreSQL's operator precedence table).
const Prec = struct {
    const none = 0;
    const @"or" = 1;
    const @"and" = 2;
    const not = 3;
    const is = 4;
    const cmp = 5;
    /// BETWEEN, IN, LIKE
    const range = 6;
    /// `||` and every operator without a place of its own
    const other = 7;
    const add = 8;
    const mul = 9;
    /// `^` is 10
    const at = 11;
    const sign = 12;
};

pub const Parser = struct {
    arena: Allocator,
    src: []const u8,
    columns: []const ast.Column,
    /// The collation's case mapping, which a literal pattern is compiled with.
    case: ast.CaseMapping = .simple,
    pos: usize = 0,
    tok: Token = .{ .kind = .end, .text = "", .at = 0 },
    nesting: u16 = 0,
    /// Inside a `b_expr` of the grammar (the bounds of BETWEEN, the operands of POSITION): no AT TIME ZONE.
    b_expr: bool = false,
    reason: []const u8 = "",
    /// Indices of the columns met, each once, in the order they appear.
    used: std.ArrayList(u32) = .empty,
    /// How many operands are `shared`.
    slots: u32 = 0,
    /// The number literal read last, for a sign before it.
    last_number: ?struct { node: *const Node, text: []const u8 } = null,
    /// The `ARRAY[…]` read last with its elements as they were written, for a cast
    /// behind it: the server casts each of them, not the array.
    last_array: ?struct { node: *const Node, items: []const *const Node } = null,

    pub fn run(p: *Parser) Error!*const Node {
        try p.next();
        const n = try p.expr(Prec.none);
        if (p.tok.kind != .end) return p.fail(error.Syntax, "the expression goes on after its end");
        return n;
    }

    fn fail(p: *Parser, e: Error, reason: []const u8) Error {
        if (p.reason.len == 0) p.reason = reason;
        return e;
    }

    // ---- lexer ---------------------------------------------------------

    fn isIdentStart(c: u8) bool {
        return std.ascii.isAlphabetic(c) or c == '_' or c >= 0x80;
    }

    fn isOpChar(c: u8) bool {
        return std.mem.findScalar(u8, "+-*/<>=~!@#%^&|`?", c) != null;
    }

    fn next(p: *Parser) Error!void {
        const s = p.src;
        while (p.pos < s.len) {
            if (std.mem.findScalar(u8, " \t\r\n\x0b\x0c", s[p.pos]) != null) {
                p.pos += 1;
            } else if (std.mem.startsWith(u8, s[p.pos..], "--")) {
                p.pos = std.mem.findAnyPos(u8, s, p.pos, "\r\n") orelse s.len;
            } else break;
        }
        const at = p.pos;
        p.tok = .{ .kind = .end, .text = "", .at = at };
        if (at >= s.len) return;
        const c = s[at];
        switch (c) {
            '(', ')', '[', ']', ',' => {
                p.pos += 1;
                p.tok = .{ .at = at, .text = s[at..p.pos], .kind = switch (c) {
                    '(' => .lparen,
                    ')' => .rparen,
                    '[' => .lbracket,
                    ']' => .rbracket,
                    else => .comma,
                } };
            },
            ':' => {
                // `name := value`, the old spelling of `name => value`
                if (std.mem.startsWith(u8, s[at..], ":=")) {
                    p.pos += 2;
                    p.tok = .{ .kind = .op, .text = ":=", .at = at };
                    return;
                }
                if (!std.mem.startsWith(u8, s[at..], "::")) {
                    // only the slice of an array has one
                    p.pos += 1;
                    p.tok = .{ .kind = .colon, .text = ":", .at = at };
                    return;
                }
                p.pos += 2;
                p.tok = .{ .kind = .typecast, .text = "::", .at = at };
            },
            '\'' => {
                p.pos += 1;
                p.tok = .{ .kind = .string, .text = try p.string(false), .at = at };
            },
            '"' => {
                p.pos += 1;
                p.tok = .{ .kind = .quoted, .text = try p.doubled('"'), .at = at };
                if (p.tok.text.len == 0) return p.fail(error.Syntax, "an empty quoted identifier");
            },
            '0'...'9', '.' => {
                p.tok = .{ .kind = .number, .text = try p.number(), .at = at };
            },
            else => {
                if (isIdentStart(c)) {
                    if ((c == 'e' or c == 'E') and at + 1 < s.len and s[at + 1] == '\'') {
                        p.pos += 2;
                        p.tok = .{ .kind = .string, .text = try p.string(true), .at = at };
                        return;
                    }
                    var end = at + 1;
                    while (end < s.len and (isIdentStart(s[end]) or std.ascii.isDigit(s[end]) or s[end] == '$')) end += 1;
                    // b'1', x'ff', n'…', u&'…': other kinds of literal
                    if (end < s.len and end == at + 1 and (s[end] == '\'' or (s[end] == '&' and end + 1 < s.len and (s[end + 1] == '\'' or s[end + 1] == '"'))) and
                        std.mem.findScalar(u8, "bBxXnNuU", c) != null) return p.fail(error.Unsupported, "a literal with this prefix");
                    p.pos = end;
                    const name = try p.arena.dupe(u8, s[at..end]);
                    for (name) |*x| x.* = std.ascii.toLower(x.*);
                    p.tok = .{ .kind = .ident, .text = name, .at = at };
                } else if (isOpChar(c)) {
                    p.tok = .{ .kind = .op, .text = try p.operator(), .at = at };
                } else return p.fail(error.Syntax, "a character no expression has");
            },
        }
    }

    /// The longest run of operator characters that is one operator: it stops
    /// before a comment, and a run of several characters ends with `+` or
    /// `-` only when it holds one of `~ ! @ # % ^ & | ` ?`.
    fn operator(p: *Parser) Error![]const u8 {
        const s = p.src;
        const at = p.pos;
        var end = at;
        while (end < s.len and isOpChar(s[end])) : (end += 1) {
            if (std.mem.startsWith(u8, s[end..], "--") or std.mem.startsWith(u8, s[end..], "/*")) break;
        }
        if (end == at) return p.fail(error.Unsupported, "a comment");
        if (std.mem.findAny(u8, s[at..end], "~!@#%^&|`?") == null) {
            while (end - at > 1 and (s[end - 1] == '+' or s[end - 1] == '-')) end -= 1;
        }
        p.pos = end;
        return if (std.mem.eql(u8, s[at..end], "!=")) "<>" else s[at..end];
    }

    fn number(p: *Parser) Error![]const u8 {
        const s = p.src;
        const at = p.pos;
        var i = at;
        var digits: usize = 0;
        while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) digits += 1;
        if (i < s.len and s[i] == '.') {
            i += 1;
            while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) digits += 1;
        }
        if (digits == 0) {
            if (i < s.len and (isIdentStart(s[i]) or s[i] == '"')) return p.fail(error.Unsupported, "a name with its table or schema");
            return p.fail(error.Syntax, "a lone point");
        }
        if (i < s.len and (s[i] == 'e' or s[i] == 'E')) {
            i += 1;
            if (i < s.len and (s[i] == '+' or s[i] == '-')) i += 1;
            const from = i;
            while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
            if (i == from) return p.fail(error.Syntax, "an exponent without digits");
        }
        if (i < s.len and (isIdentStart(s[i]) or s[i] == '.')) {
            // 0x1F, 1_000 are numbers to PostgreSQL 16 and later, 12ab is none
            return p.fail(if (s[i] == '_' or s[at] == '0') error.Unsupported else error.Syntax, "letters after a number");
        }
        p.pos = i;
        return s[at..i];
    }

    /// The rest of a string literal, `pos` after its opening quote. In an
    /// `E'…'` string the backslash escapes as PostgreSQL's lexer reads them
    /// (`scan.l`, states `xe` and `xeu`): `\b \f \n \r \t \v`, octal `\o`…`\ooo`
    /// (the value cut to a byte), `\xh`/`\xhh`, `\uXXXX`/`\UXXXXXXXX` (a high
    /// surrogate must be followed at once by the escape of a low one), any other
    /// character after a backslash is itself.
    fn string(p: *Parser, escapes: bool) Error![]const u8 {
        if (!escapes) return p.doubled('\'');
        const s = p.src;
        var out: std.ArrayList(u8) = .empty;
        // A byte from an escape that is 0 or above 0x7F: the whole text is then
        // checked when it ends, as `pg_verifymbstr` does (22021).
        var unchecked = false;
        while (p.pos < s.len) {
            const c = s[p.pos];
            p.pos += 1;
            if (c == '\'') {
                if (p.pos < s.len and s[p.pos] == '\'') {
                    p.pos += 1;
                    try out.append(p.arena, '\'');
                    continue;
                }
                if (unchecked and (std.mem.findScalar(u8, out.items, 0) != null or !std.unicode.utf8ValidateSlice(out.items)))
                    return p.fail(error.InvalidLiteral, "an escape that makes a byte no UTF-8 text has");
                return out.items;
            }
            if (c != '\\') {
                try out.append(p.arena, c);
                continue;
            }
            if (p.pos >= s.len) break;
            const e = s[p.pos];
            p.pos += 1;
            const byte: u8 = switch (e) {
                'u', 'U' => {
                    var cp = try p.unicodeEscape(e);
                    if (cp >= 0xD800 and cp <= 0xDBFF) {
                        if (p.pos + 1 >= s.len or s[p.pos] != '\\' or (s[p.pos + 1] != 'u' and s[p.pos + 1] != 'U'))
                            return p.fail(error.Syntax, "a Unicode surrogate without its second half");
                        p.pos += 2;
                        const low = try p.unicodeEscape(s[p.pos - 1]);
                        if (low < 0xDC00 or low > 0xDFFF) return p.fail(error.Syntax, "a Unicode surrogate without its second half");
                        cp = ((cp & 0x3FF) << 10) + 0x10000 + (low & 0x3FF);
                    } else if (cp >= 0xDC00 and cp <= 0xDFFF) {
                        return p.fail(error.Syntax, "a Unicode surrogate without its first half");
                    }
                    if (cp == 0 or cp > 0x10FFFF) return p.fail(error.Syntax, "a Unicode escape of no character");
                    var buf: [4]u8 = undefined;
                    const n = std.unicode.utf8Encode(@intCast(cp), &buf) catch unreachable;
                    try out.appendSlice(p.arena, buf[0..n]);
                    continue;
                },
                'x' => blk: {
                    var v: u8 = 0;
                    var digits: usize = 0;
                    while (digits < 2 and p.pos < s.len) : (digits += 1) {
                        const d = std.fmt.charToDigit(s[p.pos], 16) catch break;
                        v = v * 16 + d;
                        p.pos += 1;
                    }
                    break :blk if (digits == 0) 'x' else v;
                },
                '0'...'7' => blk: {
                    // `strtoul` of up to three digits, stored in an `unsigned char`: `\501` is `A`
                    var v: u16 = e - '0';
                    var digits: usize = 1;
                    while (digits < 3 and p.pos < s.len and s[p.pos] >= '0' and s[p.pos] <= '7') : (digits += 1) {
                        v = v * 8 + (s[p.pos] - '0');
                        p.pos += 1;
                    }
                    break :blk @truncate(v);
                },
                'b' => 0x08,
                'f' => 0x0C,
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'v' => 0x0B,
                else => e,
            };
            if (byte == 0 or byte >= 0x80) unchecked = true;
            try out.append(p.arena, byte);
        }
        return p.fail(error.Syntax, "a string without its closing quote");
    }

    /// The four or eight hex digits of `\u` or `\U`, `pos` after the letter;
    /// fewer are the server's 22025.
    fn unicodeEscape(p: *Parser, letter: u8) Error!u32 {
        const width: usize = if (letter == 'u') 4 else 8;
        var v: u32 = 0;
        for (0..width) |_| {
            if (p.pos >= p.src.len) return p.fail(error.InvalidLiteral, "a Unicode escape without its digits");
            const d = std.fmt.charToDigit(p.src[p.pos], 16) catch return p.fail(error.InvalidLiteral, "a Unicode escape without its digits");
            v = v * 16 + d;
            p.pos += 1;
        }
        return v;
    }

    fn doubled(p: *Parser, quote: u8) Error![]const u8 {
        var out: std.ArrayList(u8) = .empty;
        while (p.pos < p.src.len) {
            const c = p.src[p.pos];
            p.pos += 1;
            if (c == quote) {
                if (p.pos >= p.src.len or p.src[p.pos] != quote) return out.items;
                p.pos += 1;
            }
            try out.append(p.arena, c);
        }
        return p.fail(error.Syntax, "a text without its closing quote");
    }

    fn word(p: *const Parser, w: []const u8) bool {
        return p.tok.kind == .ident and std.mem.eql(u8, p.tok.text, w);
    }

    fn takeWord(p: *Parser, w: []const u8) Error!bool {
        if (!p.word(w)) return false;
        try p.next();
        return true;
    }

    fn needWord(p: *Parser, w: []const u8) Error!void {
        if (!try p.takeWord(w)) return p.fail(error.Syntax, "a keyword is missing");
    }

    fn need(p: *Parser, kind: Token.Kind) Error!void {
        if (p.tok.kind != kind) return p.fail(error.Syntax, switch (kind) {
            .rparen => "a closing parenthesis is missing",
            .lparen => "an opening parenthesis is missing",
            .rbracket => "a closing bracket is missing",
            else => "a part is missing",
        });
        try p.next();
    }

    /// The character after the current token, blanks skipped.
    fn peekByte(p: *const Parser) u8 {
        var i = p.pos;
        while (i < p.src.len and std.mem.findScalar(u8, " \t\r\n\x0b\x0c", p.src[i]) != null) i += 1;
        return if (i < p.src.len) p.src[i] else 0;
    }

    // ---- nodes ---------------------------------------------------------

    fn node(p: *Parser, t: Type, op: Node.Op) Error!*const Node {
        var depth: u16 = 0;
        switch (op) {
            .constant, .column, .today, .clock => {},
            .cast => |c| depth = c.arg.depth,
            .neg, .not => |a| depth = a.depth,
            .@"and", .@"or", .concat => |ab| depth = @max(ab[0].depth, ab[1].depth),
            inline .cmp, .arith, .distinct => |x| depth = @max(x.a.depth, x.b.depth),
            .is => |x| depth = x.arg.depth,
            .like => |x| depth = @max(x.arg.depth, x.pattern.depth),
            .regex => |x| depth = @max(x.arg.depth, x.pattern.depth, if (x.flags) |f| f.depth else 0),
            .any => |x| {
                depth = x.arg.depth;
                for (x.list) |n| depth = @max(depth, n.depth);
            },
            .case => |x| {
                if (x.default) |d| depth = d.depth;
                for (x.whens) |w| depth = @max(depth, w.cond.depth, w.then.depth);
            },
            .call => |x| for (x.args) |n| {
                depth = @max(depth, n.depth);
            },
            .shared => |x| depth = x.arg.depth,
            .any_array => |x| depth = @max(x.arg.depth, x.array.depth),
            .array => |list| for (list) |n| {
                depth = @max(depth, n.depth);
            },
        }
        if (depth >= max_depth) return p.fail(error.TooDeep, "");
        const n = try p.arena.create(Node);
        n.* = .{ .type = t, .op = op, .depth = depth + 1, .vars = readsColumn(op), .varchar = maybeVarchar(t, op) };
        return n;
    }

    fn readsColumn(op: Node.Op) bool {
        return switch (op) {
            .constant, .today, .clock => false,
            .column => true,
            inline .cast, .is, .shared => |x| x.arg.vars,
            .neg, .not => |a| a.vars,
            .@"and", .@"or", .concat => |ab| ab[0].vars or ab[1].vars,
            inline .cmp, .arith, .distinct => |x| x.a.vars or x.b.vars,
            .like => |x| x.arg.vars or x.pattern.vars,
            .regex => |x| x.arg.vars or x.pattern.vars or (if (x.flags) |f| f.vars else false),
            .any => |x| x.arg.vars or anyVars(x.list),
            .case => |x| {
                if (x.default) |d| if (d.vars) return true;
                for (x.whens) |w| if (w.cond.vars or w.then.vars) return true;
                return false;
            },
            .call => |x| anyVars(x.args),
            .any_array => |x| x.arg.vars or x.array.vars,
            .array => |list| anyVars(list),
        };
    }

    /// `Node.varchar` of a new node; a cast sets it by the type it names.
    fn maybeVarchar(t: Type, op: Node.Op) bool {
        if (t != .text and t != .text_array) return false;
        return switch (op) {
            // `Type.text` is a `character varying` column too; the type of an array tells
            .column => t == .text,
            .shared => |x| x.arg.varchar,
            .array => |list| anyVarchar(list),
            .case => |x| {
                if (x.default) |d| if (d.varchar) return true;
                for (x.whens) |w| if (w.then.varchar) return true;
                return false;
            },
            .call => |x| switch (x.func) {
                .coalesce, .nullif => anyVarchar(x.args),
                .array_get => x.args[0].type == .varchar_array or x.args[0].varchar,
                else => false,
            },
            else => false,
        };
    }

    fn anyVarchar(list: []const *const Node) bool {
        for (list) |n| if (n.varchar) return true;
        return false;
    }

    /// `n` as the cast to a `text` or a `character varying` (or their arrays) leaves it.
    fn withVarchar(p: *Parser, n: *const Node, varchar: bool) Error!*const Node {
        if (n.varchar == varchar) return n;
        const out = try p.arena.create(Node);
        out.* = n.*;
        out.varchar = varchar;
        return out;
    }

    fn anyVars(list: []const *const Node) bool {
        for (list) |n| if (n.vars) return true;
        return false;
    }

    /// `n` for use at several places: without this, each BETWEEN around
    /// another one would double the work.
    fn shared(p: *Parser, n: *const Node) Error!*const Node {
        switch (n.op) {
            .constant, .column, .today, .clock, .shared => return n,
            else => {},
        }
        p.slots += 1;
        return p.node(n.type, .{ .shared = .{ .arg = n, .slot = p.slots - 1 } });
    }

    fn unknownNode(p: *Parser, v: ast.Value) Error!*const Node {
        const n = try p.arena.create(Node);
        n.* = .{ .type = .text, .op = .{ .constant = v }, .unknown = true };
        return n;
    }

    /// `n` as a value of `t`, where PostgreSQL converts it by itself: an
    /// undecided literal to anything, a number to a wider one.
    fn coerce(p: *Parser, n: *const Node, t: Type) Error!*const Node {
        if (n.unknown) {
            const v = n.op.constant;
            if (t == .other) return p.fail(error.Unsupported, "a type the module has no values of");
            if (v == .null) return p.node(t, .{ .constant = .null });
            // without an offset, the session's time zone reads it
            if ((t == .timestamptz or t == .timestamptz_array) and try p.needsZone(v.text, t))
                return p.node(t, .{ .cast = .{ .arg = try p.node(.text, .{ .constant = v }), .mod = .none } });
            return p.node(t, .{ .constant = try p.literal(v.text, t) });
        }
        if (n.type == t) return n;
        if (widens(n.type, t)) return p.node(t, .{ .cast = .{ .arg = n, .mod = .none } });
        if (n.type == .other or t == .other) return p.fail(error.Unsupported, "a column of a type the module only tests for null");
        return p.fail(error.TypeMismatch, "the types do not go together");
    }

    /// A number to a wider one, a date to a timestamp, a timestamp to one
    /// with a time zone: what the server does by itself.
    fn widens(from: Type, to: Type) bool {
        return (from.isNumber() and to.isNumber() or from.isPoint() and to.isPoint()) and @backingInt(from) < @backingInt(to) or
            from == .time and to == .interval;
    }

    /// A `timestamptz` literal (or an array's) that only the session's time zone can read.
    fn needsZone(p: *Parser, s: []const u8, t: Type) Error!bool {
        _ = eval.inputDt(p.arena, s, t, null) catch |e| return e == error.NeedsZone;
        return false;
    }

    /// The text of a literal as a value of `t`.
    fn literal(p: *Parser, s: []const u8, t: Type) Error!ast.Value {
        return eval.input(p.arena, s, t, null) catch |e| switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.Unsupported => p.fail(error.Unsupported, "a literal the module has no value for"),
            else => p.fail(error.InvalidLiteral, "a literal that is no value of its type"),
        };
    }

    /// The type of the operands of an operator: a time and an interval
    /// meet as intervals, the time converted by itself; else `common`.
    fn operands(p: *Parser, list: []const *const Node) Error!Type {
        const t = if (hasArray(list)) try p.arrayOperands(list) else if (timeAndInterval(list)) .interval else try p.common(list);
        try p.equatable(t);
        return t;
    }

    fn hasArray(list: []const *const Node) bool {
        for (list) |n| if (!n.unknown and n.type.isArray()) return true;
        return false;
    }

    /// The type of the operands of an operator that takes two arrays: they are of one
    /// type (`integer[] = bigint[]` is the server's 42883), an undecided literal takes it.
    fn arrayOperands(p: *Parser, list: []const *const Node) Error!Type {
        var t: ?Type = null;
        var known: usize = 0;
        var mixed = false;
        for (list) |n| {
            if (n.unknown) continue;
            known += 1;
            if (n.type == .other) return p.fail(error.Unsupported, "a column of a type the module only tests for null");
            const have = t orelse n.type;
            t = have;
            const texts_only = have.elem() == .text and n.type.elem() == .text;
            if (have != n.type and !texts_only) return p.fail(error.TypeMismatch, "two arrays of one type are expected");
            mixed = mixed or have != n.type;
        }
        if (known > 1 and anyVarchar(list))
            return p.fail(error.Unsupported, maybe_varchar);
        if (mixed) return p.fail(error.TypeMismatch, "text[] beside character varying[]");
        return t.?;
    }

    /// `json` has no equality and no order (the server's 42883).
    fn equatable(p: *Parser, t: Type) Error!void {
        if (t == .json) return p.fail(error.TypeMismatch, "json has no comparison");
    }

    /// A time beside an interval: two categories of type, which only an
    /// operator brings together.
    fn timeAndInterval(list: []const *const Node) bool {
        var time = false;
        var interval = false;
        for (list) |n| if (!n.unknown) switch (n.type) {
            .time => time = true,
            .interval => interval = true,
            else => return false,
        };
        return time and interval;
    }

    /// The type both become in an operation (`select_common_type`).
    fn common(p: *Parser, list: []const *const Node) Error!Type {
        var t: ?Type = null;
        for (list) |n| {
            if (n.unknown) continue;
            if (n.type == .other) return p.fail(error.Unsupported, "a column of a type the module only tests for null");
            const have = t orelse {
                t = n.type;
                continue;
            };
            if (have == n.type) continue;
            if (have.isArray() and n.type.isArray()) return p.fail(error.Unsupported, "arrays of two types: write a cast");
            // a CASE of a time and an interval is refused (42804): two categories
            if (have == .time and n.type == .interval or have == .interval and n.type == .time)
                return p.fail(error.TypeMismatch, "the types do not go together");
            if (widens(have, n.type)) {
                t = n.type;
            } else if (!widens(n.type, have)) return p.fail(error.TypeMismatch, "the types do not go together");
        }
        return t orelse .text;
    }

    fn boolean(p: *Parser, n: *const Node) Error!*const Node {
        if (!n.unknown and n.type != .bool) return p.fail(error.TypeMismatch, "a condition is expected");
        return p.coerce(n, .bool);
    }

    /// An operator that orders texts needs the column's collation.
    fn ordered(p: *Parser, t: Type) Error!void {
        if (t == .text or t.elem() == .text) return p.fail(error.Unsupported, text_order);
    }

    fn compare(p: *Parser, op: ast.Cmp, a: *const Node, b: *const Node) Error!*const Node {
        const t = try p.operands(&.{ a, b });
        if (op != .eq and op != .ne) try p.ordered(t);
        return p.node(.bool, .{ .cmp = .{ .op = op, .a = try p.forComparison(a, t), .b = try p.forComparison(b, t) } });
    }

    /// `coerce` for an operand of a comparison: a date or a timestamp
    /// widened to a type whose range it leaves is compared, not refused.
    fn forComparison(p: *Parser, n: *const Node, t: Type) Error!*const Node {
        if (n.unknown or n.type == t or !n.type.isPoint() or !t.isPoint()) return p.coerce(n, t);
        return p.node(t, .{ .cast = .{ .arg = n, .mod = .compared } });
    }

    fn arith(p: *Parser, op: ast.Arith, a: *const Node, b: *const Node) Error!*const Node {
        // an interval (or a time) times a double precision: the one use of that type here
        if (op == .mul or op == .div) {
            if (isFloat8(b) and !a.unknown and (a.type == .interval or a.type == .time))
                return p.node(.interval, .{ .arith = .{ .op = op, .a = try p.coerce(a, .interval), .b = b } });
            if (op == .mul and isFloat8(a) and !b.unknown and (b.type == .interval or b.type == .time))
                return p.node(.interval, .{ .arith = .{ .op = op, .a = try p.coerce(b, .interval), .b = a } });
        }
        if (a.type == .other or b.type == .other) return p.fail(error.Unsupported, "a column of a type the module only tests for null");
        // a date with a number, another date or a literal is the date's own case
        for ([_]*const Node{ a, b }) |n| if (!n.unknown and n.type.isTemporal() and n.type != .date) return p.temporalArith(op, a, b);
        if (a.type == .date or b.type == .date) {
            // date ± integer, date - date; an undecided literal beside a date
            // is an interval or another date to PostgreSQL
            if (a.unknown or b.unknown) {
                if (op == .sub and b.unknown) return p.dateMinus(a, try p.coerce(b, .date));
                if (op == .sub and a.unknown) return p.dateMinus(try p.coerce(a, .date), b);
                return p.fail(error.Unsupported, "a literal beside a date: write its type");
            }
            if (op == .sub and a.type == .date) return p.dateMinus(a, b);
            if (op == .add and a.type == .date and (b.type == .int2 or b.type == .int4))
                return p.node(.date, .{ .arith = .{ .op = .add, .a = a, .b = try p.coerce(b, .int4) } });
            if (op == .add and b.type == .date and (a.type == .int2 or a.type == .int4))
                return p.node(.date, .{ .arith = .{ .op = .add, .a = b, .b = try p.coerce(a, .int4) } });
            return p.fail(error.TypeMismatch, "no such operation with a date");
        }
        if (a.unknown and b.unknown) return p.fail(error.TypeMismatch, "two literals without a type");
        const t = try p.common(&.{ a, b });
        if (!t.isNumber()) return p.fail(error.TypeMismatch, "a number is expected");
        return p.node(t, .{ .arith = .{ .op = op, .a = try p.coerce(a, t), .b = try p.coerce(b, t) } });
    }

    /// Timestamps, times and intervals, with the operands put in the order
    /// the evaluator takes them: a point in time first, an interval second.
    fn temporalArith(p: *Parser, op: ast.Arith, a_in: *const Node, b_in: *const Node) Error!*const Node {
        var a = a_in;
        var b = b_in;
        // an undecided literal: the other's own type where the server finds
        // that operator, an interval where only that one fits
        if (a.unknown or b.unknown) {
            const known = if (a.unknown) b.type else a.type;
            const own = op == .sub and b.unknown;
            const as: Type = switch (known) {
                .interval => .interval,
                .timestamp, .timestamptz, .time => if (own) known else if (op == .add) .interval else return p.fail(error.Unsupported, "a literal before a time: write its type"),
                else => return p.fail(error.Unsupported, "a literal beside a date: write its type"),
            };
            if (a.unknown) a = try p.coerce(a, as) else b = try p.coerce(b, as);
        }
        // an interval (a time is one here) times or divided by a number: the server's float8 factor
        const span = struct {
            fn is(n: *const Node) bool {
                return n.type == .interval or n.type == .time;
            }
        }.is;
        if ((op == .mul or op == .div) and span(a) and b.type.isNumber())
            return p.node(.interval, .{ .arith = .{ .op = op, .a = try p.coerce(a, .interval), .b = b } });
        if (op == .mul and a.type.isNumber() and span(b))
            return p.node(.interval, .{ .arith = .{ .op = op, .a = try p.coerce(b, .interval), .b = a } });
        if (op != .add and op != .sub)
            return p.fail(if (a.type == .interval or b.type == .interval) error.Unsupported else error.TypeMismatch, "only + and - with a date or a time");
        const swap = std.mem.swap;
        if (op == .add and ((a.type == .interval and b.type != .interval) or (a.type == .time and b.type == .date))) swap(*const Node, &a, &b);
        // the server's own operators of a time
        if (a.type == .date and b.type == .time) return p.node(.timestamp, .{ .arith = .{ .op = op, .a = a, .b = b } });
        if (a.type == .time and b.type == .interval) return p.node(.time, .{ .arith = .{ .op = op, .a = a, .b = b } });
        if (a.type == .time and b.type == .time) {
            // two times added are ambiguous to the server (42725)
            if (op == .add) return p.fail(error.TypeMismatch, "two times added");
            return p.node(.interval, .{ .arith = .{ .op = .sub, .a = a, .b = b } });
        }
        // elsewhere a time is an interval, by itself
        if (a.type == .time) a = try p.coerce(a, .interval);
        if (b.type == .time) b = try p.coerce(b, .interval);
        if (op == .add and a.type == .interval and b.type != .interval) swap(*const Node, &a, &b);
        if (b.type == .interval) {
            return switch (a.type) {
                // a date moved by an interval is a timestamp
                .date => p.node(.timestamp, .{ .arith = .{ .op = op, .a = try p.coerce(a, .timestamp), .b = b } }),
                .timestamp, .timestamptz, .interval => p.node(a.type, .{ .arith = .{ .op = op, .a = a, .b = b } }),
                else => p.fail(error.TypeMismatch, "no such operation with an interval"),
            };
        }
        if (op == .sub and a.type.isPoint() and b.type.isPoint()) {
            const t = try p.common(&.{ a, b });
            return p.node(.interval, .{ .arith = .{ .op = .sub, .a = try p.coerce(a, t), .b = try p.coerce(b, t) } });
        }
        return p.fail(error.TypeMismatch, "no such operation with a date or a time");
    }

    fn isFloat8(n: *const Node) bool {
        return n.op == .cast and n.op.cast.mod == .float8;
    }

    fn dateMinus(p: *Parser, a: *const Node, b: *const Node) Error!*const Node {
        if (b.type == .date) return p.node(.int4, .{ .arith = .{ .op = .sub, .a = a, .b = b } });
        if (b.type == .int2 or b.type == .int4) return p.node(.date, .{ .arith = .{ .op = .sub, .a = a, .b = try p.coerce(b, .int4) } });
        return p.fail(error.TypeMismatch, "no such operation with a date");
    }

    fn concat(p: *Parser, a: *const Node, b: *const Node) Error!*const Node {
        if (a.type == .other or b.type == .other) return p.fail(error.Unsupported, "a column of a type the module only tests for null");
        if (hasArray(&.{ a, b })) return p.fail(error.Unsupported, "the concatenation of arrays");
        // `jsonb || jsonb` (a literal beside a jsonb is one) joins two values
        const ja = !a.unknown and a.type == .jsonb;
        const jb = !b.unknown and b.type == .jsonb;
        if (ja and (b.unknown or jb) or jb and a.unknown) return p.fail(error.Unsupported, "the concatenation of jsonb values");
        if (a.type != .text and b.type != .text) return p.fail(error.TypeMismatch, "|| needs a text");
        return p.node(.text, .{ .concat = .{ try p.asText(a), try p.asText(b) } });
    }

    fn asText(p: *Parser, n: *const Node) Error!*const Node {
        if (n.unknown) return p.coerce(n, .text);
        return if (n.type == .text) n else p.node(.text, .{ .cast = .{ .arg = n, .mod = .none } });
    }

    // ---- grammar -------------------------------------------------------

    fn expr(p: *Parser, min: u8) Error!*const Node {
        if (p.nesting >= max_depth) return p.fail(error.TooDeep, "");
        p.nesting += 1;
        defer p.nesting -= 1;
        // a parenthesis, an argument or a CASE is an `a_expr` again
        const outer = p.b_expr;
        if (min == Prec.none) p.b_expr = false;
        defer p.b_expr = outer;

        var left = try p.prefix();
        // a comparison does not chain, `a < b < c` is an error, and neither
        // does what ends with the operand of a LIKE or a BETWEEN
        var compared = false;
        var ranged = false;
        while (true) {
            const t = p.tok;
            switch (t.kind) {
                .op => {
                    const c = comparison(t.text);
                    const prec: u8 = if (c != null) Prec.cmp else if (std.mem.eql(u8, t.text, "+") or std.mem.eql(u8, t.text, "-"))
                        Prec.add
                    else if (std.mem.eql(u8, t.text, "*") or std.mem.eql(u8, t.text, "/") or std.mem.eql(u8, t.text, "%"))
                        Prec.mul
                    else if (std.mem.eql(u8, t.text, "^")) 10 else Prec.other;
                    if (prec <= min) return left;
                    if (c) |op| {
                        if (compared) return p.fail(error.Syntax, "comparisons do not chain");
                        try p.next();
                        // ANY (…) ends with its parenthesis: another may follow
                        compared = !(p.word("any") or p.word("some") or p.word("all"));
                        left = if (compared) try p.compare(op, left, try p.expr(prec)) else try p.anyOf(left, op);
                        ranged = false;
                        continue;
                    }
                    // ~~ is LIKE, ~~* ILIKE, ! before either NOT
                    const like_op = if (t.text[0] == '!') t.text[1..] else t.text;
                    if (std.mem.eql(u8, like_op, "~~") or std.mem.eql(u8, like_op, "~~*")) {
                        try p.next();
                        left = try p.likeOf(left, try p.expr(prec), t.text[0] == '!', like_op.len == 3);
                    } else if (std.mem.eql(u8, t.text, "||")) {
                        try p.next();
                        left = try p.concat(left, try p.expr(prec));
                    } else if (jsonOps.get(t.text)) |jop| {
                        try p.next();
                        left = try p.jsonOp(jop, left, prec);
                    } else if (std.mem.eql(u8, like_op, "~") or std.mem.eql(u8, like_op, "~*")) {
                        // ~ matches a regular expression, ~* ignoring case, ! before either NOT
                        try p.next();
                        left = try p.regexOf(left, try p.expr(prec), null, t.text[0] == '!', like_op.len == 2);
                    } else if (t.text.len == 1 and std.mem.findScalar(u8, "+-*/%", t.text[0]) != null) {
                        try p.next();
                        left = try p.arith(switch (t.text[0]) {
                            '+' => .add,
                            '-' => .sub,
                            '*' => .mul,
                            '/' => .div,
                            else => .mod,
                        }, left, try p.expr(prec));
                    } else return p.fail(error.Unsupported, "an operator the module does not have");
                    compared = false;
                    ranged = false;
                },
                .ident => {
                    var operand_last = false;
                    if (p.word("and")) {
                        if (Prec.@"and" <= min) return left;
                        try p.next();
                        const r = try p.expr(Prec.@"and");
                        left = try p.node(.bool, .{ .@"and" = .{ try p.boolean(left), try p.boolean(r) } });
                    } else if (p.word("or")) {
                        if (Prec.@"or" <= min) return left;
                        try p.next();
                        const r = try p.expr(Prec.@"or");
                        left = try p.node(.bool, .{ .@"or" = .{ try p.boolean(left), try p.boolean(r) } });
                    } else if (p.word("is")) {
                        if (Prec.is <= min) return left;
                        try p.next();
                        left = try p.isTest(left);
                    } else if (p.word("at")) {
                        // AT TIME ZONE binds tighter than `^` and looser than a sign
                        if (Prec.at <= min or p.b_expr) return left;
                        try p.next();
                        if (p.word("local")) return p.fail(error.Unsupported, "AT LOCAL");
                        try p.needWord("time");
                        try p.needWord("zone");
                        left = try p.timezoneOf(try p.expr(Prec.at), left);
                    } else if (p.word("isnull") or p.word("notnull")) {
                        if (Prec.is <= min) return left;
                        const negate = p.word("notnull");
                        try p.next();
                        left = try p.isNode(left, .null, negate);
                    } else {
                        const not = p.word("not");
                        const operators: std.StaticStringMap(void) = .initComptime(.{
                            .{"not"}, .{"between"}, .{"in"}, .{"like"}, .{"ilike"}, .{"similar"}, .{"collate"}, .{"at"}, .{"overlaps"},
                        });
                        // THEN, FROM, AS …: the caller's
                        if (Prec.range <= min or !operators.has(p.tok.text)) return left;
                        // SIMILAR without TO separates the operands of SUBSTRING
                        var after: [8]u8 = undefined;
                        if (p.word("similar") and !std.mem.eql(u8, p.peekWord(&after), "to")) return left;
                        if (not) {
                            try p.next();
                            // what may follow NOT here
                            if (!p.word("between") and !p.word("in") and !p.word("like") and !p.word("ilike") and !p.word("similar"))
                                return p.fail(error.Syntax, "NOT between two values");
                        }
                        if (ranged) return p.fail(error.Syntax, "LIKE, IN and BETWEEN do not chain");
                        if (try p.takeWord("between")) {
                            left = try p.between(left, not);
                            operand_last = true;
                        } else if (try p.takeWord("in")) {
                            left = try p.inList(left, not);
                        } else if (p.word("like") or p.word("ilike")) {
                            const fold = p.word("ilike");
                            try p.next();
                            var pat = try p.expr(Prec.range);
                            if (try p.takeWord("escape")) pat = try p.likeEscape(pat, try p.expr(Prec.range));
                            left = try p.likeOf(left, pat, not, fold);
                            operand_last = true;
                        } else if (try p.takeWord("similar")) {
                            try p.needWord("to");
                            const pat = try p.expr(Prec.range);
                            const esc: ?*const Node = if (try p.takeWord("escape")) try p.expr(Prec.range) else null;
                            left = try p.regexOf(left, try p.similarPattern(pat, esc), null, not, false);
                            operand_last = true;
                        } else return p.fail(error.Unsupported, "an operator the module does not have");
                    }
                    compared = false;
                    ranged = operand_last;
                },
                else => return left,
            }
        }
    }

    const JsonOp = enum { get, get_text, path, path_text, exists, exists_any, exists_all, contains, contained, overlaps };
    const jsonOps: std.StaticStringMap(JsonOp) = .initComptime(.{
        .{ "->", .get },        .{ "->>", .get_text },  .{ "#>", .path },     .{ "#>>", .path_text }, .{ "?", .exists },
        .{ "?|", .exists_any }, .{ "?&", .exists_all }, .{ "@>", .contains }, .{ "<@", .contained },  .{ "&&", .overlaps },
    });

    /// The operators of `jsonb` (and the accessors of `json`) and of arrays, the
    /// operator token read.
    fn jsonOp(p: *Parser, op: JsonOp, left: *const Node, prec: u8) Error!*const Node {
        const list = op == .path or op == .path_text or op == .exists_any or op == .exists_all;
        const args = try p.arena.alloc(*const Node, 2);
        args[1] = try p.expr(prec);
        const other = "a column of a type the module only tests for null";
        switch (op) {
            .get, .get_text, .path, .path_text => {
                // `json` and `jsonb` both have them: a literal is ambiguous (42725)
                if (left.unknown) return p.fail(error.TypeMismatch, "a literal of no type before a JSON operator");
                if (left.type != .jsonb and left.type != .json) return p.fail(if (left.type == .other) error.Unsupported else error.TypeMismatch, "a JSON operator needs json or jsonb");
                args[0] = left;
                if (list) args[1] = try p.textArray(args[1]) else {
                    const k = args[1];
                    // a literal is the key, a text; `integer` takes a `smallint`
                    args[1] = if (k.unknown or k.type == .text) try p.coerce(k, .text) else if (k.type == .int2 or k.type == .int4) try p.coerce(k, .int4) else return p.fail(if (k.type == .other) error.Unsupported else error.TypeMismatch, "the key is a text, the index an integer");
                }
                const as_text = op == .get_text or op == .path_text;
                return p.callNode(if (as_text) .text else left.type, switch (op) {
                    .get => .json_get,
                    .get_text => .json_get_text,
                    .path => .json_path,
                    else => .json_path_text,
                }, args);
            },
            .exists, .exists_any, .exists_all => {
                if (!left.unknown and left.type != .jsonb) return p.fail(if (left.type == .other) error.Unsupported else error.TypeMismatch, "an operator of jsonb");
                args[0] = try p.coerce(left, .jsonb);
                if (op == .exists) {
                    if (!args[1].unknown and args[1].type != .text) return p.fail(if (args[1].type == .other) error.Unsupported else error.TypeMismatch, "the key is a text");
                    args[1] = try p.coerce(args[1], .text);
                } else args[1] = try p.textArray(args[1]);
                return p.callNode(.bool, switch (op) {
                    .exists => .jsonb_exists,
                    .exists_any => .jsonb_exists_any,
                    else => .jsonb_exists_all,
                }, args);
            },
            .contains, .contained, .overlaps => {
                const b = args[1];
                if (left.type == .other or b.type == .other) return p.fail(error.Unsupported, other);
                // two literals fit the containment of arrays, ranges and jsonb alike (42725)
                if (left.unknown and b.unknown) return p.fail(error.TypeMismatch, "two literals of no type");
                if (hasArray(&.{ left, b })) {
                    const t = try p.arrayOperands(&.{ left, b });
                    args[0] = try p.coerce(left, t);
                    args[1] = try p.coerce(b, t);
                    return p.callNode(.bool, switch (op) {
                        .contains => .array_contains,
                        .contained => .array_contained,
                        else => .array_overlaps,
                    }, args);
                }
                for ([_]*const Node{ left, b }) |n| if (op == .overlaps or !n.unknown and n.type != .jsonb)
                    return p.fail(error.TypeMismatch, "an operator of jsonb or of arrays");
                args[0] = try p.coerce(left, .jsonb);
                args[1] = try p.coerce(b, .jsonb);
                return p.callNode(.bool, if (op == .contains) .jsonb_contains else .jsonb_contained, args);
            },
        }
    }

    /// The `text[]` of `?|`, `?&`, `#>`, `#>>`; a `character varying[]` becomes one by itself.
    fn textArray(p: *Parser, n: *const Node) Error!*const Node {
        if (n.unknown) return p.coerce(n, .text_array);
        if (n.type.elem() != .text) return p.fail(if (n.type == .other) error.Unsupported else error.TypeMismatch, "keys or a path are a text[]");
        return n;
    }

    fn comparison(op: []const u8) ?ast.Cmp {
        const map: std.StaticStringMap(ast.Cmp) = .initComptime(.{
            .{ "=", .eq }, .{ "<>", .ne }, .{ "<", .lt }, .{ "<=", .le }, .{ ">", .gt }, .{ ">=", .ge },
        });
        return map.get(op);
    }

    fn likeOf(p: *Parser, a: *const Node, b: *const Node, negate: bool, fold: bool) Error!*const Node {
        try p.texts(&.{ a, b }, "LIKE takes texts");
        return p.node(.bool, .{ .like = .{ .arg = try p.coerce(a, .text), .pattern = try p.coerce(b, .text), .negate = negate, .fold = fold } });
    }

    /// The pattern `LIKE p ESCAPE e` compares with, as the server prints it.
    fn likeEscape(p: *Parser, pattern: *const Node, escape: *const Node) Error!*const Node {
        try p.texts(&.{ pattern, escape }, "ESCAPE takes texts");
        const args = try p.arena.alloc(*const Node, 2);
        args[0] = try p.coerce(pattern, .text);
        args[1] = try p.coerce(escape, .text);
        return p.callNode(.text, .like_escape, args);
    }

    /// `x ~ pattern` and its kin, `regexp_like` (with `flags`), `SIMILAR TO`.
    fn regexOf(p: *Parser, a: *const Node, b: *const Node, flags: ?*const Node, negate: bool, icase: bool) Error!*const Node {
        try p.texts(&.{ a, b }, "a regular expression takes texts");
        const pattern = try p.coerce(b, .text);
        const f = if (flags) |x| try p.coerce(x, .text) else null;
        return p.node(.bool, .{ .regex = .{
            .arg = try p.coerce(a, .text),
            .pattern = pattern,
            .flags = f,
            .negate = negate,
            .icase = icase,
            .prog = try p.program(pattern, f, icase, .match),
        } });
    }

    /// `similar_to_escape(pattern [, escape])`: what `SIMILAR TO` matches with.
    fn similarPattern(p: *Parser, pattern: *const Node, escape: ?*const Node) Error!*const Node {
        try p.texts(if (escape) |e| &.{ pattern, e } else &.{pattern}, "SIMILAR TO takes texts");
        const args = try p.arena.alloc(*const Node, if (escape == null) 1 else 2);
        args[0] = try p.coerce(pattern, .text);
        if (escape) |e| args[1] = try p.coerce(e, .text);
        return p.callNode(.text, .similar_to_escape, args);
    }

    fn constText(n: *const Node) ?[]const u8 {
        return if (n.op == .constant and n.op.constant == .text) n.op.constant.text else null;
    }

    /// The ARE of a pattern written as a literal, or as `similar_to_escape`
    /// of literals; null for one known only when the row is.
    fn patternText(p: *Parser, n: *const Node) Error!?[]const u8 {
        if (constText(n)) |s| return s;
        if (n.op != .call or n.op.call.func != .similar_to_escape) return null;
        const args = n.op.call.args;
        const pat = constText(args[0]) orelse return null;
        const esc: ?[]const u8 = if (args.len > 1) (constText(args[1]) orelse return null) else null;
        const s = are.similarEscape(p.arena, pat, esc) catch |e| return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.Unsupported => p.fail(error.Unsupported, "a SIMILAR pattern that is no UTF-8"),
            // the server's error, raised when the expression is computed
            error.InvalidPattern, error.Invalid => null,
        };
        return s.text;
    }

    /// A pattern whose text and flags are literals, compiled now: what the
    /// module cannot match exactly is refused before any row. A pattern the
    /// server refuses is left to the evaluation, which refuses it where the
    /// server raises its error: not for a null text.
    fn program(p: *Parser, pattern: *const Node, flags: ?*const Node, icase: bool, use: are.Use) Error!?*const are.Program {
        const text = try p.patternText(pattern) orelse return null;
        var f: are.Flags = .{ .icase = icase };
        if (flags) |x| {
            const parsed = are.parseFlags(constText(x) orelse return null) catch |e| return switch (e) {
                error.Unsupported => p.fail(error.Unsupported, "a flag of a regular expression the module does not have"),
                else => null,
            };
            // the server's 22023
            if (parsed.global and use != .replace) return null;
            f = parsed.flags;
        }
        var why: []const u8 = "";
        const prog = are.compile(p.arena, text, f, p.case, &why) catch |e| return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.Invalid => null,
            error.Unsupported => p.fail(error.Unsupported, why),
        };
        are.fitFor(&prog, use, &why) catch return p.fail(error.Unsupported, why);
        const out = try p.arena.create(are.Program);
        out.* = prog;
        return out;
    }

    fn texts(p: *Parser, list: []const *const Node, reason: []const u8) Error!void {
        for (list) |n| if (n.type != .text) return p.fail(if (n.type == .other) error.Unsupported else error.TypeMismatch, reason);
    }

    fn isNode(p: *Parser, arg: *const Node, what: anytype, negate: bool) Error!*const Node {
        try p.settled(arg);
        return p.node(.bool, .{ .is = .{ .arg = arg, .what = what, .negate = negate } });
    }

    fn isTest(p: *Parser, left: *const Node) Error!*const Node {
        const negate = try p.takeWord("not");
        if (try p.takeWord("null")) return p.isNode(left, .null, negate);
        if (try p.takeWord("true")) return p.isNode(try p.boolean(left), .true, negate);
        if (try p.takeWord("false")) return p.isNode(try p.boolean(left), .false, negate);
        if (try p.takeWord("unknown")) return p.isNode(try p.boolean(left), .null, negate);
        if (try p.takeWord("json")) return p.isJson(left, negate);
        if (try p.takeWord("distinct")) {
            try p.needWord("from");
            const right = try p.expr(Prec.is);
            if (p.word("is") or p.word("isnull") or p.word("notnull")) return p.fail(error.Syntax, "IS does not chain after DISTINCT FROM");
            const t = try p.operands(&.{ left, right });
            return p.node(.bool, .{ .distinct = .{ .a = try p.forComparison(left, t), .b = try p.forComparison(right, t), .negate = negate } });
        }
        return p.fail(if (p.tok.kind == .ident) error.Unsupported else error.Syntax, "IS takes NULL, TRUE, FALSE, UNKNOWN or DISTINCT FROM");
    }

    /// `v IS [NOT] JSON [VALUE | ARRAY | OBJECT | SCALAR] [WITH | WITHOUT UNIQUE [KEYS]]`
    /// (PostgreSQL 16) of a text, a `json` or a `jsonb`.
    fn isJson(p: *Parser, left: *const Node, negate: bool) Error!*const Node {
        var t: ast.JsonTest = .{};
        if (try p.takeWord("value")) {} else if (try p.takeWord("array")) {
            t.kind = .array;
        } else if (try p.takeWord("object")) {
            t.kind = .object;
        } else if (try p.takeWord("scalar")) t.kind = .scalar;
        if (p.word("with") or p.word("without")) {
            t.unique = p.word("with");
            try p.next();
            try p.needWord("unique");
            _ = try p.takeWord("keys");
        }
        // `char(n)` and `bytea` are taken too: the module has no values of them
        if (!left.unknown and left.type != .text and left.type != .json and left.type != .jsonb)
            return p.fail(if (left.type == .other) error.Unsupported else error.TypeMismatch, "IS JSON takes a text, json or jsonb");
        const args = try p.arena.alloc(*const Node, 1);
        args[0] = try p.coerce(left, if (left.unknown) .text else left.type);
        const n = try p.node(.bool, .{ .call = .{ .func = .is_json, .args = args, .json = t } });
        return if (negate) p.node(.bool, .{ .not = n }) else n;
    }

    fn between(p: *Parser, operand: *const Node, negate: bool) Error!*const Node {
        const x = try p.shared(operand);
        const symmetric = try p.takeWord("symmetric");
        if (!symmetric) _ = try p.takeWord("asymmetric");
        // the bounds are above the comparisons, so AND is BETWEEN's own
        // the first bound is a `b_expr`, the second an `a_expr`
        const outer = p.b_expr;
        p.b_expr = true;
        const first = try p.expr(Prec.range);
        p.b_expr = outer;
        try p.needWord("and");
        const second = try p.expr(Prec.range);
        if (symmetric) {
            // As PostgreSQL expands it (`transformAExprBetween`): each bound is read twice
            const lo = try p.shared(first);
            const hi = try p.shared(second);
            if (negate) {
                const below = try p.node(.bool, .{ .@"or" = .{ try p.compare(.lt, x, lo), try p.compare(.gt, x, hi) } });
                const above = try p.node(.bool, .{ .@"or" = .{ try p.compare(.lt, x, hi), try p.compare(.gt, x, lo) } });
                return p.node(.bool, .{ .@"and" = .{ below, above } });
            }
            const up = try p.node(.bool, .{ .@"and" = .{ try p.compare(.ge, x, lo), try p.compare(.le, x, hi) } });
            const down = try p.node(.bool, .{ .@"and" = .{ try p.compare(.ge, x, hi), try p.compare(.le, x, lo) } });
            return p.node(.bool, .{ .@"or" = .{ up, down } });
        }
        const lo = first;
        const hi = second;
        if (negate) return p.node(.bool, .{ .@"or" = .{ try p.compare(.lt, x, lo), try p.compare(.gt, x, hi) } });
        return p.node(.bool, .{ .@"and" = .{ try p.compare(.ge, x, lo), try p.compare(.le, x, hi) } });
    }

    /// As PostgreSQL takes a list apart (`transformAExprIn`): two or more items
    /// without a column become one array, computed whole; the others are
    /// compared one by one behind it, and none after the first that decides.
    fn inList(p: *Parser, operand: *const Node, negate: bool) Error!*const Node {
        const x = try p.shared(operand);
        try p.need(.lparen);
        if (p.word("select") or p.word("with")) return p.fail(error.Unsupported, "a subquery");
        const list = try p.exprList(.rparen);
        if (list.len == 0) return p.fail(error.Syntax, "an empty list");
        const op: ast.Cmp = if (negate) .ne else .eq;
        var fixed: std.ArrayList(*const Node) = .empty;
        for (list) |n| if (!n.vars) try fixed.append(p.arena, n);
        // an array needs one type of the items and the operand; else each
        // item is compared by itself
        try fixed.append(p.arena, x);
        const as_array = fixed.items.len > 2 and !timeAndInterval(fixed.items) and !hasArray(fixed.items);
        _ = fixed.pop();
        var r: ?*const Node = if (as_array) try p.listNode(x, op, fixed.items, negate) else null;
        for (list) |n| {
            if (as_array and !n.vars) continue;
            const one = try p.compare(op, x, n);
            r = if (r) |l| try p.node(.bool, if (negate) .{ .@"and" = .{ l, one } } else .{ .@"or" = .{ l, one } }) else one;
        }
        return r.?;
    }

    fn listNode(p: *Parser, x: *const Node, op: ast.Cmp, list: []*const Node, all: bool) Error!*const Node {
        const every = try p.arena.alloc(*const Node, list.len + 1);
        every[0] = x;
        @memcpy(every[1..], list);
        const t = try p.operands(every);
        if (op != .eq and op != .ne) try p.ordered(t);
        for (list) |*n| n.* = try p.coerce(n.*, t);
        return p.node(.bool, .{ .any = .{ .arg = try p.forComparison(x, t), .op = op, .list = list, .all = all } });
    }

    /// `x = ANY (array)`, or `ALL`. An `ARRAY[…]` (as PostgreSQL prints an `IN`
    /// list, with the casts it puts on the elements and on the array) stays the list it is.
    fn anyOf(p: *Parser, x: *const Node, op: ast.Cmp) Error!*const Node {
        const all = p.word("all");
        try p.next();
        try p.need(.lparen);
        if (p.word("select") or p.word("with")) return p.fail(error.Unsupported, "a subquery");
        const n = try p.expr(Prec.none);
        try p.need(.rparen);
        try p.settled(n);
        if (n.op == .array) return p.listNode(x, op, try p.arena.dupe(*const Node, n.op.array), all);
        if (n.unknown) {
            // an undecided literal is an array of what stands before the operator
            const t = if (x.unknown) .text else x.type;
            try p.equatable(t);
            const of = t.arrayOf(false) orelse return p.fail(if (t == .other) error.Unsupported else error.TypeMismatch, "ANY and ALL of an array of arrays");
            if (op != .eq and op != .ne) try p.ordered(t);
            return p.node(.bool, .{ .any_array = .{ .arg = try p.coerce(x, t), .op = op, .array = try p.coerce(n, of), .all = all } });
        }
        const e = n.type.elem() orelse return p.fail(if (n.type == .other) error.Unsupported else error.TypeMismatch, "ANY and ALL take an array");
        // the operator is chosen by the element
        const t = try p.operands(&.{ x, try p.node(e, .{ .constant = .null }) });
        if (op != .eq and op != .ne) try p.ordered(t);
        const list = if (t == e) n else try p.node(t.arrayOf(false).?, .{ .cast = .{ .arg = n, .mod = if (t.isPoint()) .compared else .none } });
        return p.node(.bool, .{ .any_array = .{ .arg = try p.forComparison(x, t), .op = op, .array = list, .all = all } });
    }

    /// `ARRAY[…]`, the token at the word.
    fn arrayNode(p: *Parser) Error!*const Node {
        try p.next();
        if (p.tok.kind == .lparen) return p.fail(error.Unsupported, "a subquery");
        try p.need(.lbracket);
        if (p.tok.kind == .lbracket) return p.fail(error.Unsupported, "an array of arrays");
        const items = try p.exprList(.rbracket);
        // a cast behind it gives the elements their type; without one they agree on it
        if (p.castAhead()) return p.keepArray(items);
        const n = try p.arrayOf(items);
        p.last_array = .{ .node = n, .items = items };
        return n;
    }

    /// `items` brought to the type they have in common (`transformArrayExpr`).
    fn arrayOf(p: *Parser, items: []const *const Node) Error!*const Node {
        if (items.len == 0) return p.fail(error.TypeMismatch, "an empty ARRAY[] without a type");
        if (hasArray(items)) return p.fail(error.Unsupported, "an array of arrays");
        const t = try p.common(items);
        const of = t.arrayOf(false) orelse return p.fail(error.Unsupported, "an array the module does not have");
        const out = try p.arena.alloc(*const Node, items.len);
        for (out, items) |*o, n| o.* = try p.coerce(n, t);
        return p.node(of, .{ .array = out });
    }

    /// Whether a cast follows the token's place, behind closing parentheses at most.
    fn castAhead(p: *const Parser) bool {
        var at = p.tok.at;
        while (at < p.src.len and std.mem.findScalar(u8, ") \t\r\n\x0b\x0c", p.src[at]) != null) at += 1;
        const rest = p.src[at..];
        return std.mem.startsWith(u8, rest, "::") or std.ascii.startsWithIgnoreCase(rest, "as");
    }

    /// An `ARRAY[…]` that a cast may give its type: what is wrong with it is
    /// reported when the cast turns out not to be its own.
    fn keepArray(p: *Parser, items: []const *const Node) Error!*const Node {
        const reason = p.reason;
        const n = p.arrayOf(items) catch |e| blk: {
            if (e == error.OutOfMemory or e == error.TooDeep) return e;
            p.reason = reason;
            break :blk try p.node(.other, .{ .array = items });
        };
        p.last_array = .{ .node = n, .items = items };
        return n;
    }

    /// Refuses the `ARRAY[…]` of `keepArray` that has no type yet.
    fn settled(p: *Parser, n: *const Node) Error!void {
        if (n.op != .array or n.type != .other) return;
        _ = try p.arrayOf(n.op.array);
        return p.fail(error.Unsupported, "an array the module does not have");
    }

    /// `n[i]`, `n[i][j]` …, the token behind `n`: a column or a parenthesis.
    fn subscripts(p: *Parser, n: *const Node) Error!*const Node {
        if (p.tok.kind != .lbracket) return n;
        const e = n.type.elem() orelse return p.fail(if (n.type == .other or n.type == .jsonb) error.Unsupported else error.TypeMismatch, "a subscript of something that is no array");
        var args: std.ArrayList(*const Node) = .empty;
        try args.append(p.arena, n);
        while (p.tok.kind == .lbracket) {
            try p.next();
            if (p.tok.kind == .colon) return p.fail(error.Unsupported, "a slice of an array");
            const i = try p.expr(Prec.none);
            if (p.tok.kind == .colon) return p.fail(error.Unsupported, "a slice of an array");
            try p.need(.rbracket);
            // converted as by an assignment: any number, a fraction rounded
            if (!i.unknown and !i.type.isNumber()) return p.fail(if (i.type == .other) error.Unsupported else error.TypeMismatch, "a subscript is an integer");
            try args.append(p.arena, try p.castNode(i, .{ .type = .int4, .mod = .none }));
        }
        // the server's 54000
        if (args.items.len > arrays.max_dims + 1) return p.fail(error.Unsupported, "more dimensions than an array has");
        return p.callNode(e, .array_get, args.items);
    }

    fn exprList(p: *Parser, close: Token.Kind) Error![]*const Node {
        var out: std.ArrayList(*const Node) = .empty;
        if (p.tok.kind != close) while (true) {
            try out.append(p.arena, try p.expr(Prec.none));
            if (p.tok.kind != .comma) break;
            try p.next();
        };
        try p.need(close);
        return out.items;
    }

    fn prefix(p: *Parser) Error!*const Node {
        const t = p.tok;
        if (t.kind == .op and (std.mem.eql(u8, t.text, "-") or std.mem.eql(u8, t.text, "+"))) {
            try p.next();
            const arg = try p.expr(Prec.sign);
            // the sign belongs to a literal before its type is chosen:
            // -2147483648 is an integer, 2147483648 a bigint
            if (p.last_number) |l| if (l.node == arg and t.text[0] == '-')
                return p.numberNode(if (l.text[0] == '-') l.text[1..] else try p.arena.print("-{s}", .{l.text}));
            if (t.text[0] == '-' and !arg.unknown and arg.type == .interval) return p.node(.interval, .{ .neg = arg });
            // a time negated is an interval
            if (t.text[0] == '-' and !arg.unknown and arg.type == .time) return p.node(.interval, .{ .neg = try p.coerce(arg, .interval) });
            if (arg.unknown or !arg.type.isNumber()) return p.fail(if (arg.type == .interval) error.Unsupported else if (arg.unknown or arg.type == .other) error.Unsupported else error.TypeMismatch, "a sign before something that is no number");
            return if (t.text[0] == '+') arg else p.node(arg.type, .{ .neg = arg });
        }
        if (t.kind == .ident and std.mem.eql(u8, t.text, "not")) {
            try p.next();
            return p.node(.bool, .{ .not = try p.boolean(try p.expr(Prec.not)) });
        }
        return p.postfix(try p.primary());
    }

    fn postfix(p: *Parser, n: *const Node) Error!*const Node {
        var left = n;
        while (p.tok.kind == .typecast) {
            try p.next();
            left = try p.castNode(left, try p.typeName());
        }
        if (p.tok.kind == .lbracket) return p.fail(error.Unsupported, "a subscript");
        return left;
    }

    const TypeName = struct {
        type: Type,
        mod: ast.Mod,
        /// `character varying`, which `Type.text` does not tell.
        varchar: bool = false,
    };

    /// A type, or an array of it: `integer[]`, `integer[3][]`, `integer ARRAY[3]`. The
    /// numbers mean nothing to the server either.
    fn typeName(p: *Parser) Error!TypeName {
        const one = try p.scalarName();
        const word_form = p.word("array");
        if (!word_form and p.tok.kind != .lbracket) return one;
        if (word_form) try p.next();
        var first = true;
        while (p.tok.kind == .lbracket and (first or !word_form)) : (first = false) {
            try p.next();
            if (p.tok.kind == .number and std.mem.findNone(u8, p.tok.text, "0123456789") == null) {
                try p.next();
            } else if (word_form) return p.fail(error.Syntax, "a size is missing");
            try p.need(.rbracket);
        }
        const of = if (one.mod == .float8) null else one.type.arrayOf(one.varchar);
        return .{ .type = of orelse return p.fail(error.Unsupported, "an array the module does not have"), .mod = one.mod };
    }

    fn scalarName(p: *Parser) Error!TypeName {
        if (p.tok.kind == .quoted) return p.fail(error.Unsupported, "a type the module does not have");
        if (p.tok.kind != .ident) return p.fail(error.Syntax, "a type is missing");
        var name = p.tok.text;
        try p.next();
        if (std.mem.eql(u8, name, "character") and p.word("varying")) {
            try p.next();
            name = "character varying";
        }
        const eq = std.mem.eql;
        if (eq(u8, name, "timestamp") or eq(u8, name, "time") or eq(u8, name, "timestamptz") or eq(u8, name, "interval")) {
            var places: ?u16 = null;
            if (p.tok.kind == .lparen) {
                try p.next();
                places = try p.typeArg();
                try p.need(.rparen);
            }
            if ((eq(u8, name, "timestamp") or eq(u8, name, "time")) and (p.word("with") or p.word("without"))) {
                const with = p.word("with");
                try p.next();
                try p.needWord("time");
                try p.needWord("zone");
                if (with and eq(u8, name, "time")) return p.fail(error.Unsupported, "a type the module does not have");
                name = if (eq(u8, name, "time")) "time" else if (with) "timestamptz" else "timestamp";
            }
            if (eq(u8, name, "interval") and p.tok.kind == .ident and fields.has(p.tok.text)) return p.fail(error.Unsupported, "an interval with fields");
            // more places than six are six, with a warning
            return .{ .type = ast.names.get(name).?, .mod = if (places) |n| .{ .precision = @intCast(@min(n, 6)) } else .none };
        }
        if (eq(u8, name, "double") and p.word("precision") or eq(u8, name, "float8")) {
            if (eq(u8, name, "double")) try p.next();
            return .{ .type = .other, .mod = .float8 };
        }
        const t = ast.names.get(name) orelse return p.fail(error.Unsupported, "a type the module does not have");
        var mod: ast.Mod = .none;
        if (p.tok.kind == .lparen) {
            try p.next();
            const first = try p.typeArg();
            var second: ?i32 = null;
            if (p.tok.kind == .comma) {
                try p.next();
                second = try p.signedTypeArg();
            }
            try p.need(.rparen);
            if (t == .numeric) {
                // PostgreSQL 15 and later (numeric.c, `numeric_typmod_check`): the scale is
                // -1000 to 1000, negative (rounding to tens, hundreds…) or above the precision.
                const scale = second orelse 0;
                if (first < 1 or first > 1000) return p.fail(error.Syntax, "numeric's precision is 1 to 1000");
                if (scale < -1000 or scale > 1000) return p.fail(error.Syntax, "numeric's scale is -1000 to 1000");
                mod = .{ .numeric = .{ .precision = first, .scale = @intCast(scale) } };
            } else if (t == .text and second == null and !std.mem.eql(u8, name, "text")) {
                if (first < 1) return p.fail(error.Syntax, "a length of at least 1");
                mod = .{ .length = first };
            } else return p.fail(error.Syntax, "a type without a size");
        }
        return .{ .type = t, .mod = mod, .varchar = Type.isVarchar(name) };
    }

    /// What may follow an interval's name or literal: `interval '1' hour`.
    const fields: std.StaticStringMap(void) = .initComptime(.{ .{"year"}, .{"month"}, .{"day"}, .{"hour"}, .{"minute"}, .{"second"} });

    /// The word after the current token, folded to lower case; "" for none.
    fn peekWord(p: *const Parser, buf: []u8) []const u8 {
        var i = p.pos;
        while (i < p.src.len and std.mem.findScalar(u8, " \t\r\n\x0b\x0c", p.src[i]) != null) i += 1;
        var n: usize = 0;
        while (i < p.src.len and n < buf.len and (isIdentStart(p.src[i]) or std.ascii.isDigit(p.src[i]))) : (i += 1) {
            buf[n] = std.ascii.toLower(p.src[i]);
            n += 1;
        }
        return buf[0..n];
    }

    /// A type's second modifier: a number with an optional minus (the server
    /// folds `-3`; a plus sign is not a constant to it).
    fn signedTypeArg(p: *Parser) Error!i32 {
        if (p.tok.kind == .op and std.mem.eql(u8, p.tok.text, "-")) {
            try p.next();
            return -@as(i32, try p.typeArg());
        }
        return try p.typeArg();
    }

    fn typeArg(p: *Parser) Error!u16 {
        if (p.tok.kind == .op) return p.fail(error.Unsupported, "a negative scale");
        if (p.tok.kind != .number) return p.fail(error.Syntax, "a size is a number");
        const n = std.fmt.parseInt(u16, p.tok.text, 10) catch return p.fail(error.Unsupported, "a size this large");
        try p.next();
        return n;
    }

    fn castNode(p: *Parser, n: *const Node, ty: TypeName) Error!*const Node {
        const to = ty.type;
        // a sign before the cast is not the literal's: `-2147483648::bigint` is a bigint
        p.last_number = null;
        if (n.op == .array and to.isArray()) if (p.last_array) |l| if (l.node == n) {
            // the server casts the elements as they were written
            if (hasArray(l.items)) return p.fail(error.Unsupported, "an array of arrays");
            const items = try p.arena.alloc(*const Node, l.items.len);
            for (items, l.items) |*o, e| o.* = try p.castNode(e, .{ .type = to.elem().?, .mod = ty.mod, .varchar = to == .varchar_array });
            return p.withVarchar(try p.node(to, .{ .array = items }), false);
        };
        try p.settled(n);
        if (ty.mod == .float8) {
            // a literal is read as a number here, which gives the same double (NaN and infinity are not read)
            const num = if (n.unknown) try p.coerce(n, .numeric) else n;
            if (!num.type.isNumber()) return p.fail(error.Unsupported, "a double precision value");
            return p.node(.other, .{ .cast = .{ .arg = num, .mod = .float8 } });
        }
        const from = n.type;
        if (!n.unknown and from == .other) return p.fail(error.Unsupported, "a column of a type the module only tests for null");
        // jsonb to a number or a boolean: the server's casts of a scalar, not here
        if (!n.unknown and (from.elem() orelse from) == .jsonb and to.isArray() == from.isArray()) switch (to.elem() orelse to) {
            .text, .json, .jsonb => {},
            else => return p.fail(error.Unsupported, "a cast of jsonb to a scalar type"),
        };
        const arg = if (n.unknown) try p.coerce(n, to) else n;
        if (!n.unknown and from != to) {
            // an array to an array by the cast of the elements, to and from a text by its text
            const ok = if (from.isArray() and to.isArray()) castable(from.elem().?, to.elem().?) else if (from.isArray() or to.isArray()) from == .text or to == .text else castable(from, to);
            if (!ok) return p.fail(error.TypeMismatch, "no such conversion");
        }
        if (arg.type == to and ty.mod == .none) return p.withVarchar(arg, ty.varchar);
        return p.withVarchar(try p.node(to, .{ .cast = .{ .arg = arg, .mod = ty.mod } }), ty.varchar);
    }

    /// Whether the server has a cast between two scalar types.
    fn castable(from: Type, to: Type) bool {
        return from == to or from == .text or to == .text or (from == .json and to == .jsonb) or (from == .jsonb and to == .json) or (from.isNumber() and to.isNumber()) or
            (from == .bool and to == .int4) or (from == .int4 and to == .bool) or
            (from.isPoint() and to.isPoint() or (from == .timestamp or from == .timestamptz or from == .interval) and to == .time or from == .time and to == .interval);
    }

    fn primary(p: *Parser) Error!*const Node {
        const t = p.tok;
        switch (t.kind) {
            .number => {
                try p.next();
                return p.numberNode(t.text);
            },
            .string => {
                try p.next();
                // two strings with a line end between them are one to SQL
                if (p.tok.kind == .string) return p.fail(error.Unsupported, "a string in two parts");
                return p.unknownNode(.{ .text = t.text });
            },
            .lparen => {
                try p.next();
                if (p.word("select") or p.word("with")) return p.fail(error.Unsupported, "a subquery");
                const n = try p.expr(Prec.none);
                if (p.tok.kind == .comma) return p.fail(error.Unsupported, "a row of values");
                try p.need(.rparen);
                return p.subscripts(n);
            },
            .quoted => {
                try p.next();
                if (p.tok.kind == .lparen) return p.call(t.text);
                return p.subscripts(try p.columnNode(t.text));
            },
            .ident => return p.wordNode(t.text),
            .end => return p.fail(error.Syntax, "the expression ends too early"),
            .op => return p.fail(if (std.mem.eql(u8, t.text, "*")) error.Syntax else error.Unsupported, "an operator where a value is expected"),
            else => return p.fail(error.Syntax, "a value is expected"),
        }
    }

    fn numberNode(p: *Parser, s: []const u8) Error!*const Node {
        const whole = std.mem.findAny(u8, s, ".eE") == null;
        const n = if (whole) std.fmt.parseInt(i64, s, 10) catch null else null;
        const made = if (n) |x|
            try p.node(if (std.math.cast(i32, x) != null) .int4 else .int8, .{ .constant = .{ .int = x } })
        else
            try p.node(.numeric, .{ .constant = try p.literal(s, .numeric) });
        p.last_number = .{ .node = made, .text = s };
        return made;
    }

    fn columnNode(p: *Parser, name: []const u8) Error!*const Node {
        if (p.tok.kind == .number and p.tok.text.len > 0 and p.tok.text[0] == '.') return p.fail(error.Syntax, "a number after a name");
        for (p.columns, 0..) |c, i| if (std.mem.eql(u8, c.name, name)) {
            const idx: u32 = @intCast(i);
            if (std.mem.findScalar(u32, p.used.items, idx) == null) try p.used.append(p.arena, idx);
            return p.node(c.type, .{ .column = idx });
        };
        return p.fail(error.UnknownColumn, "no such column");
    }

    fn wordNode(p: *Parser, w: []const u8) Error!*const Node {
        const eq = std.mem.eql;
        if (eq(u8, w, "true") or eq(u8, w, "false")) {
            try p.next();
            return p.node(.bool, .{ .constant = .{ .bool = w[0] == 't' } });
        }
        if (eq(u8, w, "null")) {
            try p.next();
            return p.unknownNode(.null);
        }
        if (eq(u8, w, "current_date")) {
            try p.next();
            return p.node(.date, .today);
        }
        const clocks: std.StaticStringMap(@FieldType(Node.Op, "clock")) = .initComptime(.{
            .{ "current_timestamp", .now }, .{ "localtimestamp", .localtimestamp }, .{ "localtime", .localtime },
        });
        if (clocks.get(w)) |k| {
            try p.next();
            if (p.tok.kind == .lparen) return p.fail(error.Unsupported, "a clock with its precision");
            return p.node(switch (k) {
                .now => .timestamptz,
                .localtimestamp => .timestamp,
                .localtime => .time,
            }, .{ .clock = k });
        }
        if (eq(u8, w, "case")) return p.caseNode();
        // `concat(VARIADIC array)`
        if (eq(u8, w, "variadic")) return p.fail(error.Unsupported, "VARIADIC");
        if (eq(u8, w, "cast")) {
            try p.next();
            try p.need(.lparen);
            const n = try p.expr(Prec.none);
            try p.needWord("as");
            const ty = try p.typeName();
            try p.need(.rparen);
            return p.castNode(n, ty);
        }
        if (eq(u8, w, "array")) return p.arrayNode();
        if (eq(u8, w, "row") and p.peekByte() == '(' or eq(u8, w, "exists") and p.peekByte() == '(')
            return p.fail(error.Unsupported, "a row or a subquery");
        if (eq(u8, w, "current_timestamp") or eq(u8, w, "localtimestamp") or eq(u8, w, "current_time") or eq(u8, w, "localtime") or
            eq(u8, w, "current_user") or eq(u8, w, "session_user") or eq(u8, w, "user") or eq(u8, w, "current_role"))
            return p.fail(error.Unsupported, "a value only the server has");
        if (p.peekByte() == '(') {
            if (reserved.has(w) and !eq(u8, w, "left") and !eq(u8, w, "right")) return p.fail(error.Syntax, "a keyword where a value is expected");
            try p.next();
            return p.call(w);
        }
        // `date '2026-01-01'`, `timestamp with time zone '…'`
        var buf: [8]u8 = undefined;
        const after = p.peekWord(&buf);
        const zoned = (eq(u8, w, "timestamp") or eq(u8, w, "time")) and (eq(u8, after, "with") or eq(u8, after, "without"));
        if ((p.peekByte() == '\'' or zoned) and !reserved.has(w)) {
            const ty = try p.typeName();
            // the grammar has no array type before a literal
            if (p.tok.kind != .string or ty.type.isArray()) return p.fail(error.Syntax, "a literal is expected");
            const s = p.tok.text;
            try p.next();
            if (ty.type == .interval and p.tok.kind == .ident and fields.has(p.tok.text)) return p.fail(error.Unsupported, "an interval with fields");
            return p.castNode(try p.unknownNode(.{ .text = s }), ty);
        }
        if (reserved.has(w)) return p.fail(error.Syntax, "a keyword where a value is expected");
        try p.next();
        return p.subscripts(try p.columnNode(w));
    }

    fn caseNode(p: *Parser) Error!*const Node {
        try p.next();
        const subject: ?*const Node = if (p.word("when")) null else try p.shared(try p.expr(Prec.none));
        var whens: std.ArrayList(ast.When) = .empty;
        var results: std.ArrayList(*const Node) = .empty;
        while (try p.takeWord("when")) {
            const c = try p.expr(Prec.none);
            try p.needWord("then");
            const r = try p.expr(Prec.none);
            const cond = if (subject) |s| try p.compare(.eq, s, c) else try p.boolean(c);
            try whens.append(p.arena, .{ .cond = cond, .then = r });
            try results.append(p.arena, r);
        }
        if (whens.items.len == 0) return p.fail(error.Syntax, "CASE without WHEN");
        var default: ?*const Node = null;
        if (try p.takeWord("else")) {
            default = try p.expr(Prec.none);
            try results.append(p.arena, default.?);
        }
        try p.needWord("end");
        const t = try p.common(results.items);
        for (whens.items) |*w| w.then = try p.coerce(w.then, t);
        if (default) |d| default = try p.coerce(d, t);
        return p.node(t, .{ .case = .{ .whens = whens.items, .default = default } });
    }

    const Called = enum { coalesce, nullif, greatest, least, abs, round, trunc, ceil, ceiling, floor, mod, length, char_length, character_length, btrim, ltrim, rtrim, trim, left, right, extract, lower, upper, like_escape, now, transaction_timestamp, date_trunc, timezone, age, justify_days, justify_hours, justify_interval, strpos, position, substr, substring, replace, starts_with, similar_to_escape, regexp_like, regexp_count, regexp_instr, regexp_substr, regexp_replace, concat, concat_ws, lpad, rpad, repeat, reverse, split_part, translate, octet_length, bit_length, ascii, chr, overlay, to_hex, initcap, num_nulls, num_nonnulls, sign, div, gcd, lcm, scale, min_scale, trim_scale, factorial, width_bucket, make_date, make_time, make_timestamp, make_timestamptz, make_interval, date_bin, isfinite, date_add, date_subtract, to_char, to_date, to_timestamp, to_number, jsonb_typeof, json_typeof, cardinality, array_length, array_lower, array_upper, array_ndims, array_dims, array_position, array_to_string };

    /// A function call, the token at its opening parenthesis.
    fn call(p: *Parser, name: []const u8) Error!*const Node {
        const f = std.meta.stringToEnum(Called, name) orelse return p.fail(error.Unsupported, "a function the module does not have");
        try p.need(.lparen);
        switch (f) {
            .trim => return p.trim(),
            .extract => return p.extract(),
            .position => return p.position(),
            .substring => return p.substring(),
            .overlay => return p.overlay(),
            .make_date, .make_time, .make_timestamp, .make_timestamptz, .make_interval => return p.makeCall(f),
            else => {},
        }
        if (p.tok.kind == .op and std.mem.eql(u8, p.tok.text, "*")) return p.fail(error.Syntax, "");
        if (p.word("distinct") or p.word("all")) return p.fail(error.Unsupported, "an aggregate");
        const args = try p.exprList(.rparen);
        switch (f) {
            .coalesce, .greatest, .least => {
                if (args.len == 0) return p.fail(error.Syntax, "a function without arguments");
                const t = try p.common(args);
                if (f != .coalesce) try p.ordered(t);
                if (f != .coalesce) try p.equatable(t);
                for (args) |*a| a.* = try p.coerce(a.*, t);
                return p.callNode(t, switch (f) {
                    .coalesce => .coalesce,
                    .greatest => .greatest,
                    else => .least,
                }, args);
            },
            .nullif => {
                if (args.len != 2) return p.fail(error.Syntax, "NULLIF takes two values");
                const t = if (hasArray(args)) try p.arrayOperands(args) else try p.common(args);
                try p.equatable(t);
                // two integers are compared as they are, and the first keeps its type
                const first = args[0].type;
                const result = if (t.isInt() and !args[0].unknown) first else t;
                for (args) |*a| a.* = try p.coerce(a.*, t);
                return p.callNode(result, .nullif, args);
            },
            .mod => {
                try p.count(args, 2, 2);
                if (args[0].unknown or args[1].unknown) return p.fail(error.Unsupported, "a literal without a type");
                return p.arith(.mod, args[0], args[1]);
            },
            .abs => {
                try p.count(args, 1, 1);
                try p.number1(args[0]);
                return p.callNode(args[0].type, .abs, args);
            },
            .round, .trunc, .ceil, .ceiling, .floor => {
                try p.count(args, 1, if (f == .round or f == .trunc) 2 else 1);
                try p.number1(args[0]);
                // of one integer PostgreSQL takes the double precision function
                if (args.len == 1 and args[0].type != .numeric) return p.fail(error.Unsupported, "rounding an integer gives a double precision");
                args[0] = try p.coerce(args[0], .numeric);
                if (args.len == 2) {
                    if (args[1].type == .int8 or args[1].type == .numeric) return p.fail(error.TypeMismatch, "the places are an integer");
                    args[1] = try p.coerce(args[1], .int4);
                }
                return p.callNode(.numeric, switch (f) {
                    .round => .round,
                    .trunc => .trunc,
                    .floor => .floor,
                    else => .ceil,
                }, args);
            },
            .length, .char_length, .character_length => {
                try p.count(args, 1, 1);
                args[0] = try p.coerce(args[0], .text);
                return p.callNode(.int4, .length, args);
            },
            .btrim, .ltrim, .rtrim => {
                try p.count(args, 1, 2);
                for (args) |*a| a.* = try p.coerce(a.*, .text);
                return p.callNode(.text, switch (f) {
                    .btrim => .btrim,
                    .ltrim => .ltrim,
                    else => .rtrim,
                }, args);
            },
            .lower, .upper => {
                try p.count(args, 1, 1);
                try p.texts(args, "a text is expected");
                args[0] = try p.coerce(args[0], .text);
                return p.callNode(.text, if (f == .lower) .lower else .upper, args);
            },
            .like_escape => {
                try p.count(args, 2, 2);
                return p.likeEscape(args[0], args[1]);
            },
            .now, .transaction_timestamp => {
                try p.count(args, 0, 0);
                return p.node(.timestamptz, .{ .clock = .now });
            },
            .left, .right => {
                try p.count(args, 2, 2);
                args[0] = try p.coerce(args[0], .text);
                args[1] = try p.coerce(args[1], .int4);
                return p.callNode(.text, if (f == .left) .left else .right, args);
            },
            .strpos => {
                try p.count(args, 2, 2);
                try p.textArgs(args);
                return p.callNode(.int4, .strpos, args);
            },
            .substr => {
                try p.count(args, 2, 3);
                try p.textArgs(args[0..1]);
                for (args[1..]) |*a| a.* = try p.coerce(a.*, .int4);
                return p.callNode(.text, .substr, args);
            },
            .replace => {
                try p.count(args, 3, 3);
                try p.textArgs(args);
                return p.callNode(.text, .replace, args);
            },
            .starts_with => {
                try p.count(args, 2, 2);
                try p.textArgs(args);
                return p.callNode(.bool, .starts_with, args);
            },
            .age => {
                // age(x) is age(CURRENT_DATE, x), in the type of x (a date is a timestamptz)
                if (args.len == 1) {
                    if (args[0].unknown) return p.fail(error.Unsupported, "a literal without a type");
                    var t = args[0].type;
                    if (!t.isPoint()) return p.fail(if (t == .other) error.Unsupported else error.TypeMismatch, "AGE takes timestamps");
                    if (t == .date) t = .timestamptz;
                    const pair = try p.arena.alloc(*const Node, 2);
                    pair[0] = try p.coerce(try p.node(.date, .today), t);
                    pair[1] = try p.coerce(args[0], t);
                    return p.callNode(.interval, .age, pair);
                }
                try p.count(args, 2, 2);
                if (args[0].unknown and args[1].unknown) return p.fail(error.Unsupported, "a literal without a type");
                // a literal takes the other's type
                var t = try p.common(args);
                if (!t.isPoint()) return p.fail(if (t == .other) error.Unsupported else error.TypeMismatch, "AGE takes timestamps");
                // two dates are two timestamptz to the server, the type it prefers
                if (t == .date) t = .timestamptz;
                for (args) |*a| a.* = try p.coerce(a.*, t);
                return p.callNode(.interval, .age, args);
            },
            .justify_days, .justify_hours, .justify_interval => {
                try p.count(args, 1, 1);
                if (args[0].unknown) args[0] = try p.coerce(args[0], .interval);
                if (args[0].type == .time) args[0] = try p.coerce(args[0], .interval);
                if (args[0].type != .interval) return p.fail(if (args[0].type == .other) error.Unsupported else error.TypeMismatch, "an interval is expected");
                return p.callNode(.interval, switch (f) {
                    .justify_days => .justify_days,
                    .justify_hours => .justify_hours,
                    else => .justify_interval,
                }, args);
            },
            .date_trunc => {
                // date_trunc(unit, value [, zone]): the unit a literal here
                try p.count(args, 2, 3);
                const u = args[0];
                if (!u.unknown and u.type != .text) return p.fail(if (u.type == .other) error.Unsupported else error.TypeMismatch, "the unit is a text");
                if (u.op != .constant or u.op.constant == .null) return p.fail(error.Unsupported, "a unit that is not a literal");
                var lower: [16]u8 = undefined;
                const unit_text = u.op.constant.text;
                if (unit_text.len > lower.len) return p.fail(error.Unsupported, "a unit of DATE_TRUNC the module does not have");
                const unit = std.meta.stringToEnum(ast.Unit, std.ascii.lowerString(&lower, unit_text)) orelse
                    return p.fail(error.Unsupported, "a unit of DATE_TRUNC the module does not have");
                var v = args[1];
                const zoned = args.len == 3;
                // a literal without a type is ambiguous beside two arguments, a timestamptz beside three
                if (v.unknown) {
                    if (!zoned) return p.fail(error.Unsupported, "a literal without a type");
                    v = try p.coerce(v, .timestamptz);
                }
                // a date is taken as a timestamptz, the type the server prefers; a time is an interval
                if (v.type == .date) v = try p.coerce(v, .timestamptz);
                if (v.type == .time and !zoned) v = try p.coerce(v, .interval);
                if (zoned and v.type == .timestamp) v = try p.coerce(v, .timestamptz);
                if (v.type == .interval and !zoned) {
                    if (unit == .week) return p.fail(error.Unsupported, "DATE_TRUNC of an interval to weeks");
                } else if (v.type != .timestamp and v.type != .timestamptz) {
                    return p.fail(if (v.type == .other) error.Unsupported else error.TypeMismatch, "DATE_TRUNC takes a timestamp");
                }
                const rest = try p.arena.alloc(*const Node, args.len - 1);
                rest[0] = v;
                if (zoned) {
                    if (!args[2].unknown and args[2].type != .text) return p.fail(if (args[2].type == .other) error.Unsupported else error.TypeMismatch, "the time zone is a text");
                    rest[1] = try p.coerce(args[2], .text);
                }
                return p.node(v.type, .{ .call = .{ .func = .date_trunc, .args = rest, .unit = unit } });
            },
            .timezone => {
                try p.count(args, 2, 2);
                return p.timezoneOf(args[0], args[1]);
            },
            .similar_to_escape => {
                try p.count(args, 1, 2);
                return p.similarPattern(args[0], if (args.len > 1) args[1] else null);
            },
            .regexp_like => {
                try p.count(args, 2, 3);
                return p.regexOf(args[0], args[1], if (args.len > 2) args[2] else null, false, false);
            },
            .regexp_count, .regexp_instr, .regexp_substr, .regexp_replace => return p.regexpCall(f, args),
            .concat, .concat_ws, .num_nulls, .num_nonnulls => {
                // VARIADIC "any": each value as it is, at least one; a literal is a text
                if (args.len < @as(usize, if (f == .concat_ws) 2 else 1)) return p.fail(error.TypeMismatch, "the number of arguments");
                const counts = f == .num_nulls or f == .num_nonnulls;
                for (args, 0..) |*a, i| {
                    try p.settled(a.*);
                    // the separator of concat_ws is a text
                    if (a.*.unknown or f == .concat_ws and i == 0) {
                        a.* = try p.coerce(a.*, .text);
                    } else if (!counts and a.*.type == .other) return p.fail(error.Unsupported, "the text of a type the module has no values of");
                }
                return p.callNode(if (counts) .int4 else .text, switch (f) {
                    .concat => .concat,
                    .concat_ws => .concat_ws,
                    .num_nulls => .num_nulls,
                    else => .num_nonnulls,
                }, args);
            },
            .lpad, .rpad => {
                try p.count(args, 2, 3);
                args[0] = try p.coerce(args[0], .text);
                args[1] = try p.coerce(args[1], .int4);
                if (args.len > 2) args[2] = try p.coerce(args[2], .text);
                return p.callNode(.text, if (f == .lpad) .lpad else .rpad, args);
            },
            .repeat => {
                try p.count(args, 2, 2);
                args[0] = try p.coerce(args[0], .text);
                args[1] = try p.coerce(args[1], .int4);
                return p.callNode(.text, .repeat, args);
            },
            .reverse, .initcap, .octet_length, .bit_length, .ascii => {
                try p.count(args, 1, 1);
                // ICU's word breaks and its locale's rules (Dutch `ij`) decide INITCAP
                if (f == .initcap and p.case == .full) return p.fail(error.Unsupported, "INITCAP under an ICU collation");
                args[0] = try p.coerce(args[0], .text);
                return switch (f) {
                    .reverse => p.callNode(.text, .reverse, args),
                    .initcap => p.callNode(.text, .initcap, args),
                    .octet_length => p.callNode(.int4, .octet_length, args),
                    .bit_length => p.callNode(.int4, .bit_length, args),
                    else => p.callNode(.int4, .ascii, args),
                };
            },
            .split_part => {
                try p.count(args, 3, 3);
                try p.textArgs(args[0..2]);
                args[2] = try p.coerce(args[2], .int4);
                return p.callNode(.text, .split_part, args);
            },
            .translate => {
                try p.count(args, 3, 3);
                try p.textArgs(args);
                return p.callNode(.text, .translate, args);
            },
            .chr => {
                try p.count(args, 1, 1);
                args[0] = try p.coerce(args[0], .int4);
                return p.callNode(.text, .chr, args);
            },
            .to_hex => {
                try p.count(args, 1, 1);
                // a literal fits int4 and int8 alike: the server's 42725
                if (!args[0].type.isInt()) return p.fail(if (args[0].type == .other) error.Unsupported else error.TypeMismatch, "an integer is expected");
                // integer and bigint both take a smallint: the server calls it ambiguous (42725)
                if (args[0].type == .int2) return p.fail(error.TypeMismatch, "TO_HEX of a smallint is ambiguous");
                return p.callNode(.text, .to_hex, args);
            },
            .sign => {
                try p.count(args, 1, 1);
                try p.number1(args[0]);
                // of an integer PostgreSQL takes the double precision function
                if (args[0].type != .numeric) return p.fail(error.Unsupported, "SIGN of an integer gives a double precision");
                return p.callNode(.numeric, .sign, args);
            },
            .div => {
                try p.count(args, 2, 2);
                for (args) |*a| a.* = try p.coerce(a.*, .numeric);
                return p.callNode(.numeric, .div, args);
            },
            .gcd, .lcm => {
                try p.count(args, 2, 2);
                // two literals fit every form: the server's 42725
                var t = try p.common(args);
                if (!t.isNumber()) return p.fail(error.TypeMismatch, "a number is expected");
                // no operand of integer, bigint or numeric: three forms fit equally (42725)
                if (t == .int2) return p.fail(error.TypeMismatch, "GCD or LCM of smallints is ambiguous");
                for (args) |*a| a.* = try p.coerce(a.*, t);
                return p.callNode(t, if (f == .gcd) .gcd else .lcm, args);
            },
            .scale, .min_scale, .trim_scale => {
                try p.count(args, 1, 1);
                args[0] = try p.coerce(args[0], .numeric);
                return switch (f) {
                    .scale => p.callNode(.int4, .scale, args),
                    .min_scale => p.callNode(.int4, .min_scale, args),
                    else => p.callNode(.numeric, .trim_scale, args),
                };
            },
            .factorial => {
                try p.count(args, 1, 1);
                args[0] = try p.coerce(args[0], .int8);
                return p.callNode(.numeric, .factorial, args);
            },
            .width_bucket => {
                try p.count(args, 4, 4);
                args[3] = try p.coerce(args[3], .int4);
                // a numeric operand chooses the numeric form, else the server takes double precision
                var numeric_form = false;
                for (args[0..3]) |a| if (a.type == .numeric) {
                    numeric_form = true;
                };
                if (numeric_form) {
                    for (args[0..3]) |*a| a.* = try p.coerce(a.*, .numeric);
                } else for (args[0..3]) |a| if (!a.type.isInt() and !isFloat8(a))
                    return p.fail(if (a.unknown or a.type == .other) error.Unsupported else error.TypeMismatch, "WIDTH_BUCKET of double precision takes integers or numbers cast to it");
                return p.callNode(.int4, .width_bucket, args);
            },
            .date_bin => {
                try p.count(args, 3, 3);
                args[0] = try p.coerce(args[0], .interval);
                for (args[1..]) |a| if (!a.unknown and !a.type.isPoint())
                    return p.fail(if (a.type == .other) error.Unsupported else error.TypeMismatch, "DATE_BIN takes timestamps");
                // two literals, or two dates, are two timestamptz to the server, the type it prefers
                var t: Type = if (args[1].unknown and args[2].unknown) .timestamptz else try p.common(args[1..3]);
                if (t == .date) t = .timestamptz;
                for (args[1..]) |*a| a.* = try p.coerce(a.*, t);
                return p.callNode(t, .date_bin, args);
            },
            .isfinite => {
                try p.count(args, 1, 1);
                // a literal fits the four types, the server's 42725: it is typed text here, which is no match either
                if (args[0].type == .time) args[0] = try p.coerce(args[0], .interval);
                if (!args[0].type.isPoint() and args[0].type != .interval)
                    return p.fail(if (args[0].type == .other) error.Unsupported else error.TypeMismatch, "ISFINITE takes a date, a timestamp or an interval");
                return p.callNode(.bool, .isfinite, args);
            },
            .date_add, .date_subtract => {
                try p.count(args, 2, 3);
                args[0] = try p.coerce(args[0], .timestamptz);
                args[1] = try p.coerce(args[1], .interval);
                if (args.len > 2) args[2] = try p.coerce(args[2], .text);
                return p.callNode(.timestamptz, if (f == .date_add) .date_add else .date_subtract, args);
            },
            .to_char => {
                try p.count(args, 2, 2);
                const v = args[0];
                if (v.unknown) return p.fail(error.Unsupported, "a literal without a type");
                // the server's overloads: integer, bigint, numeric, timestamp, timestamptz, interval
                // (smallint is read as integer, a date as timestamptz, a time as an interval)
                const t: Type = switch (v.type) {
                    .int2, .int4 => .int4,
                    .int8, .numeric, .timestamp, .timestamptz, .interval => v.type,
                    .date => .timestamptz,
                    .time => .interval,
                    .other => return p.fail(error.Unsupported, "a column of a type the module only tests for null"),
                    else => return p.fail(error.TypeMismatch, "TO_CHAR takes a number, a date or time, or an interval"),
                };
                args[0] = try p.coerce(v, t);
                args[1] = try p.coerce(args[1], .text);
                return p.callNode(.text, .to_char, args);
            },
            .to_date, .to_timestamp, .to_number => {
                try p.count(args, 2, 2);
                for (args) |*a| a.* = try p.coerce(a.*, .text);
                return p.callNode(switch (f) {
                    .to_date => .date,
                    .to_timestamp => .timestamptz,
                    else => .numeric,
                }, switch (f) {
                    .to_date => .to_date,
                    .to_timestamp => .to_timestamp,
                    else => .to_number,
                }, args);
            },
            .jsonb_typeof, .json_typeof => {
                try p.count(args, 1, 1);
                const t: Type = if (f == .jsonb_typeof) .jsonb else .json;
                if (args[0].type == .other) return p.fail(error.Unsupported, "a column of a type the module only tests for null");
                args[0] = try p.coerce(args[0], t);
                return p.callNode(.text, if (f == .jsonb_typeof) .jsonb_typeof else .json_typeof, args);
            },
            .cardinality, .array_ndims, .array_dims, .array_length, .array_lower, .array_upper => {
                const with_dim = f == .array_length or f == .array_lower or f == .array_upper;
                try p.count(args, if (with_dim) 2 else 1, if (with_dim) 2 else 1);
                try p.anArray(args[0]);
                if (with_dim) args[1] = try p.coerce(args[1], .int4);
                return switch (f) {
                    .cardinality => p.callNode(.int4, .cardinality, args),
                    .array_ndims => p.callNode(.int4, .array_ndims, args),
                    .array_dims => p.callNode(.text, .array_dims, args),
                    .array_length => p.callNode(.int4, .array_length, args),
                    .array_lower => p.callNode(.int4, .array_lower, args),
                    else => p.callNode(.int4, .array_upper, args),
                };
            },
            .array_position => {
                // the array and the element become one type they have in common, the array its array
                try p.count(args, 2, 3);
                if (!args[0].unknown) try p.anArray(args[0]);
                const e: ?Type = if (args[0].unknown) null else args[0].type.elem().?;
                const t = if (e) |x| try p.common(&.{ try p.node(x, .{ .constant = .null }), args[1] }) else try p.common(args[1..2]);
                const of = t.arrayOf(e != null and args[0].type == .varchar_array) orelse return p.fail(error.TypeMismatch, "no array of that element");
                args[0] = if (e == null) try p.coerce(args[0], of) else if (e == t) args[0] else try p.node(of, .{ .cast = .{ .arg = args[0], .mod = .none } });
                args[1] = try p.coerce(args[1], t);
                if (args.len > 2) args[2] = try p.coerce(args[2], .int4);
                return p.callNode(.int4, .array_position, args);
            },
            .array_to_string => {
                try p.count(args, 2, 3);
                try p.anArray(args[0]);
                for (args[1..]) |*a| a.* = try p.coerce(a.*, .text);
                return p.callNode(.text, .array_to_string, args);
            },
            .make_date, .make_time, .make_timestamp, .make_timestamptz, .make_interval => unreachable,
            .trim, .extract, .position, .substring, .overlay => unreachable,
        }
    }

    /// `make_date` … `make_interval`: positional arguments, then `name => value` ones
    /// (the server's own order of the two); `make_interval` fills the arguments it
    /// is not given with 0, so that the call always has its seven.
    fn makeCall(p: *Parser, f: Called) Error!*const Node {
        const names: []const []const u8 = switch (f) {
            .make_date => &.{ "year", "month", "day" },
            .make_time => &.{ "hour", "min", "sec" },
            .make_timestamp, .make_timestamptz => &.{ "year", "month", "mday", "hour", "min", "sec", "timezone" },
            else => &.{ "years", "months", "weeks", "days", "hours", "mins", "secs" },
        };
        var slots: [7]?*const Node = @splat(null);
        var positional: usize = 0;
        var named = false;
        if (p.tok.kind != .rparen) while (true) {
            if (try p.nameAhead()) {
                const at = for (names, 0..) |n, i| {
                    if (std.mem.eql(u8, n, p.tok.text)) break i;
                } else return p.fail(error.TypeMismatch, "no argument of that name");
                try p.next();
                try p.next();
                if (slots[at] != null) return p.fail(error.Syntax, "an argument given twice");
                slots[at] = try p.expr(Prec.none);
                named = true;
            } else {
                if (named) return p.fail(error.Syntax, "a positional argument after a named one");
                if (positional == names.len) return p.fail(error.TypeMismatch, "the number of arguments");
                slots[positional] = try p.expr(Prec.none);
                positional += 1;
            }
            if (p.tok.kind != .comma) break;
            try p.next();
        };
        try p.need(.rparen);
        const wanted: usize = switch (f) {
            .make_date, .make_time => 3,
            .make_timestamp, .make_timestamptz => 6,
            else => 0,
        };
        for (slots[0..wanted]) |s| if (s == null) return p.fail(error.TypeMismatch, "an argument is missing");
        // the time zone of `make_timestamptz` is the one that may stay out; no other has a seventh
        if (f == .make_timestamp and slots[6] != null) return p.fail(error.TypeMismatch, "the number of arguments");
        var out: std.ArrayList(*const Node) = .empty;
        for (slots[0..names.len], 0..) |s, i| {
            if (i >= wanted and wanted != 0 and s == null) continue;
            const n = s orelse try p.node(.int4, .{ .constant = .{ .int = 0 } });
            const is_sec = (f == .make_time and i == 2) or ((f == .make_timestamp or f == .make_timestamptz) and i == 5) or (f == .make_interval and i == 6);
            try out.append(p.arena, if (is_sec) try p.secsArg(n) else if (f == .make_timestamptz and i == 6) try p.coerce(n, .text) else try p.coerce(n, .int4));
        }
        return p.callNode(switch (f) {
            .make_date => .date,
            .make_time => .time,
            .make_timestamp => .timestamp,
            .make_timestamptz => .timestamptz,
            else => .interval,
        }, switch (f) {
            .make_date => .make_date,
            .make_time => .make_time,
            .make_timestamp => .make_timestamp,
            .make_timestamptz => .make_timestamptz,
            else => .make_interval,
        }, out.items);
    }

    /// Whether the identifier at the token is followed by `=>` or `:=`; the lexer stays where it was.
    fn nameAhead(p: *Parser) Error!bool {
        if (p.tok.kind != .ident) return false;
        const pos = p.pos;
        const tok = p.tok;
        try p.next();
        const named = p.tok.kind == .op and (std.mem.eql(u8, p.tok.text, "=>") or std.mem.eql(u8, p.tok.text, ":="));
        p.pos = pos;
        p.tok = tok;
        return named;
    }

    /// A `double precision` argument: an integer, a number or one cast to it; a literal is a number.
    fn secsArg(p: *Parser, n: *const Node) Error!*const Node {
        if (isFloat8(n)) return n;
        if (n.unknown) return p.coerce(n, .numeric);
        if (!n.type.isNumber()) return p.fail(if (n.type == .other) error.Unsupported else error.TypeMismatch, "a number is expected");
        return n;
    }

    /// `timezone(zone, v)` and `v AT TIME ZONE zone`: a timestamp read in the zone
    /// is a timestamptz, a timestamptz written in it a timestamp. A date or a literal
    /// is a timestamptz, as the server resolves them.
    fn timezoneOf(p: *Parser, zone: *const Node, v: *const Node) Error!*const Node {
        var z = zone;
        if (z.unknown) z = try p.coerce(z, .text);
        if (z.type != .text and z.type != .interval) return p.fail(if (z.type == .other) error.Unsupported else error.TypeMismatch, "a time zone is a text or an interval");
        var x = v;
        if (x.unknown or x.type == .date) x = try p.coerce(x, .timestamptz);
        if (x.type == .time) return p.fail(error.Unsupported, "a time with time zone");
        if (x.type != .timestamp and x.type != .timestamptz) return p.fail(if (x.type == .other) error.Unsupported else error.TypeMismatch, "a timestamp is expected");
        const args = try p.arena.alloc(*const Node, 2);
        args[0] = z;
        args[1] = x;
        return p.callNode(if (x.type == .timestamp) .timestamptz else .timestamp, .timezone, args);
    }

    /// `regexp_count`, `regexp_instr`, `regexp_substr`, `regexp_replace`:
    /// the arguments a call leaves out are filled with the server's defaults,
    /// so that each function has one layout (see `ast.Func`).
    fn regexpCall(p: *Parser, called: Called, given_args: []*const Node) Error!*const Node {
        var args = given_args;
        // the place of each argument after the text and the pattern, and its type
        const Arg = struct { kind: enum { start, n, endoption, flags, subexpr, replacement }, default: ast.Value };
        const one: ast.Value = .{ .int = 1 };
        const zero: ast.Value = .{ .int = 0 };
        const none: ast.Value = .{ .text = "" };
        var func: ast.Func = undefined;
        var result: Type = .int4;
        var use: are.Use = .span;
        const layout: []const Arg = switch (called) {
            .regexp_count => blk: {
                func = .regexp_count;
                break :blk &.{ .{ .kind = .start, .default = one }, .{ .kind = .flags, .default = none } };
            },
            .regexp_instr => blk: {
                func = .regexp_instr;
                break :blk &.{ .{ .kind = .start, .default = one }, .{ .kind = .n, .default = one }, .{ .kind = .endoption, .default = zero }, .{ .kind = .flags, .default = none }, .{ .kind = .subexpr, .default = zero } };
            },
            .regexp_substr => blk: {
                func = .regexp_substr;
                result = .text;
                break :blk &.{ .{ .kind = .start, .default = one }, .{ .kind = .n, .default = one }, .{ .kind = .flags, .default = none }, .{ .kind = .subexpr, .default = zero } };
            },
            else => blk: {
                result = .text;
                use = .replace;
                if (args.len < 3) return p.fail(error.TypeMismatch, "the number of arguments");
                // the fourth argument is the flags or the start: a literal is a text, as the server prefers
                if (args.len == 4 and args[3].type == .text) {
                    const with_start = try p.arena.alloc(*const Node, 5);
                    @memcpy(with_start[0..3], args[0..3]);
                    with_start[3] = try p.node(.int4, .{ .constant = one });
                    with_start[4] = args[3];
                    args = with_start;
                }
                // with a start and no count the count follows from the flags, as without either
                const counted = given_args.len >= 5;
                func = if (counted) .regexp_replace_at else .regexp_replace;
                break :blk if (counted)
                    &.{ .{ .kind = .replacement, .default = none }, .{ .kind = .start, .default = one }, .{ .kind = .n, .default = one }, .{ .kind = .flags, .default = none } }
                else
                    &.{ .{ .kind = .replacement, .default = none }, .{ .kind = .start, .default = one }, .{ .kind = .flags, .default = none } };
            },
        };
        try p.count(args, 2, 2 + layout.len);
        try p.texts(args[0..2], "a regular expression takes texts");
        const out = try p.arena.alloc(*const Node, 2 + layout.len);
        out[0] = try p.coerce(args[0], .text);
        out[1] = try p.coerce(args[1], .text);
        var flags: ?*const Node = null;
        for (layout, 0..) |l, i| {
            const given: ?*const Node = if (2 + i < args.len) args[2 + i] else null;
            if (l.kind == .subexpr) if (given) |x| {
                // 0 is the whole match; below it the server's 22023, a null the null
                const v = try p.coerce(x, .int4);
                if (v.op != .constant or v.op.constant == .int and v.op.constant.int > 0)
                    return p.fail(error.Unsupported, "a subexpression of a regular expression: what its parentheses match follows Spencer's rules");
            };
            const t: Type = switch (l.kind) {
                .flags, .replacement => .text,
                else => .int4,
            };
            const n = if (given) |x| try p.coerce(x, t) else try p.node(t, .{ .constant = l.default });
            if (l.kind == .flags) flags = n;
            out[2 + i] = n;
        }
        return p.node(result, .{ .call = .{ .func = func, .args = out, .prog = try p.program(out[1], flags, false, use) } });
    }

    fn callNode(p: *Parser, t: Type, f: ast.Func, args: []const *const Node) Error!*const Node {
        return p.node(t, .{ .call = .{ .func = f, .args = args } });
    }

    /// The `anyarray` of a function: a literal does not tell its type (42804).
    fn anArray(p: *Parser, n: *const Node) Error!void {
        if (n.unknown or !n.type.isArray()) return p.fail(if (n.type == .other) error.Unsupported else error.TypeMismatch, "an array is expected");
    }

    fn count(p: *Parser, args: []const *const Node, lo: usize, hi: usize) Error!void {
        if (args.len < lo or args.len > hi) return p.fail(error.TypeMismatch, "the number of arguments");
    }

    fn number1(p: *Parser, n: *const Node) Error!void {
        if (n.unknown) return p.fail(error.Unsupported, "a literal without a type");
        if (!n.type.isNumber()) return p.fail(if (n.type == .other) error.Unsupported else error.TypeMismatch, "a number is expected");
    }

    /// `TRIM([BOTH|LEADING|TRAILING] [characters] FROM text)`, `TRIM(text)`.
    fn trim(p: *Parser) Error!*const Node {
        const f: ast.Func = if (try p.takeWord("leading")) .ltrim else if (try p.takeWord("trailing")) .rtrim else blk: {
            _ = try p.takeWord("both");
            break :blk .btrim;
        };
        const args = try p.arena.alloc(*const Node, 2);
        var n: usize = 1;
        if (try p.takeWord("from")) {
            args[0] = try p.coerce(try p.expr(Prec.none), .text);
        } else {
            const first = try p.coerce(try p.expr(Prec.none), .text);
            if (try p.takeWord("from")) {
                args[0] = try p.coerce(try p.expr(Prec.none), .text);
                args[1] = first;
                n = 2;
            } else args[0] = first;
        }
        if (p.tok.kind == .comma) return p.fail(error.Unsupported, "TRIM with a list");
        try p.need(.rparen);
        return p.callNode(.text, f, args[0..n]);
    }

    /// Text arguments: an undecided literal becomes text, another type is no match.
    fn textArgs(p: *Parser, args: []*const Node) Error!void {
        for (args) |*a| a.* = try p.coerce(a.*, .text);
    }

    /// `POSITION(sub IN text)`: the operands are `b_expr`, which has no `IN`.
    fn position(p: *Parser) Error!*const Node {
        const args = try p.arena.alloc(*const Node, 2);
        const outer = p.b_expr;
        p.b_expr = true;
        defer p.b_expr = outer;
        args[1] = try p.expr(Prec.range);
        try p.needWord("in");
        args[0] = try p.expr(Prec.range);
        try p.need(.rparen);
        try p.textArgs(args);
        return p.callNode(.int4, .strpos, args);
    }

    /// `OVERLAY(text PLACING new FROM start [FOR count])`, the form `pg_get_expr`
    /// prints, and `overlay(text, new, start [, count])`.
    fn overlay(p: *Parser) Error!*const Node {
        var list: std.ArrayList(*const Node) = .empty;
        try list.append(p.arena, try p.expr(Prec.none));
        if (try p.takeWord("placing")) {
            try list.append(p.arena, try p.expr(Prec.none));
            try p.needWord("from");
            try list.append(p.arena, try p.expr(Prec.none));
            if (try p.takeWord("for")) try list.append(p.arena, try p.expr(Prec.none));
        } else while (p.tok.kind == .comma) {
            try p.next();
            try list.append(p.arena, try p.expr(Prec.none));
        }
        try p.need(.rparen);
        const args = list.items;
        try p.count(args, 3, 4);
        try p.textArgs(args[0..2]);
        for (args[2..]) |*a| a.* = try p.coerce(a.*, .int4);
        return p.callNode(.text, .overlay, args);
    }

    /// `SUBSTRING(text FROM from [FOR count])`, `SUBSTRING(text FOR count)` and
    /// `SUBSTRING(text, from [, count])`. A text where `from` stands is a
    /// pattern: `FROM pattern` and `(text, pattern)` a regular expression,
    /// `SIMILAR pattern ESCAPE escape`, `FROM pattern FOR escape` and
    /// `(text, pattern, escape)` a SQL pattern.
    fn substring(p: *Parser) Error!*const Node {
        var args = try p.arena.alloc(*const Node, 3);
        args[0] = try p.expr(Prec.none);
        var n: usize = 1;
        if (try p.takeWord("similar")) {
            args[1] = try p.expr(Prec.none);
            try p.needWord("escape");
            args[2] = try p.expr(Prec.none);
            try p.need(.rparen);
            return p.similarSubstring(args);
        }
        if (p.word("from") or p.word("for")) {
            if (try p.takeWord("from")) {
                args[1] = try p.expr(Prec.none);
            } else args[1] = try p.node(.int4, .{ .constant = .{ .int = 1 } });
            n = 2;
            if (try p.takeWord("for")) {
                args[2] = try p.expr(Prec.none);
                n = 3;
            }
        } else {
            while (p.tok.kind == .comma and n < 3) {
                try p.next();
                args[n] = try p.expr(Prec.none);
                n += 1;
            }
            if (p.tok.kind == .comma) return p.fail(error.TypeMismatch, "the number of arguments");
            if (n < 2) return p.fail(error.TypeMismatch, "the number of arguments");
        }
        try p.need(.rparen);
        args = args[0..n];
        // a literal FROM beside a number FOR is a number too: substring(text, int, int)
        const third_text = n == 3 and args[2].type == .text;
        if (n >= 2 and (args[1].type == .text and !args[1].unknown or args[1].unknown and (n == 2 or third_text))) {
            if (n == 3) return p.similarSubstring(args);
            try p.texts(args, "a regular expression takes texts");
            try p.textArgs(args);
            return p.node(.text, .{ .call = .{ .func = .regexp_substring, .args = args, .prog = try p.program(args[1], null, false, .substring) } });
        }
        try p.textArgs(args[0..1]);
        for (args[1..]) |*x| x.* = try p.coerce(x.*, .int4);
        return p.callNode(.text, .substr, args);
    }

    /// `SUBSTRING(text SIMILAR pattern ESCAPE escape)`: the part of the text
    /// between the pattern's escape-double-quotes.
    fn similarSubstring(p: *Parser, args: []*const Node) Error!*const Node {
        try p.texts(args, "SUBSTRING with SIMILAR takes texts");
        try p.textArgs(args);
        var similar: ?*const are.SimilarSubstring = null;
        if (constText(args[1])) |pat| if (constText(args[2])) |esc| {
            if (are.similarEscape(p.arena, pat, esc)) |sim| {
                var why: []const u8 = "";
                const x = try p.arena.create(are.SimilarSubstring);
                if (are.SimilarSubstring.init(p.arena, sim, p.case, &why)) |ok| {
                    x.* = ok;
                    similar = x;
                } else |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.Unsupported => return p.fail(error.Unsupported, why),
                    // the server's error, raised when the expression is computed
                    error.Invalid => {},
                }
            } else |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Unsupported => return p.fail(error.Unsupported, "a SIMILAR pattern that is no UTF-8"),
                // the server's error, raised when the expression is computed
                error.InvalidPattern, error.Invalid => {},
            }
        };
        return p.node(.text, .{ .call = .{ .func = .similar_substring, .args = args, .similar = similar } });
    }

    fn extract(p: *Parser) Error!*const Node {
        if (p.tok.kind != .ident and p.tok.kind != .string) return p.fail(error.Syntax, "EXTRACT needs a field");
        const field = std.meta.stringToEnum(ast.Field, p.tok.text) orelse return p.fail(error.Unsupported, "a field of EXTRACT the module does not have");
        try p.next();
        try p.needWord("from");
        const n = try p.expr(Prec.none);
        try p.need(.rparen);
        if (n.unknown) return p.fail(error.Unsupported, "a literal without a type");
        if (!n.type.isTemporal()) return p.fail(if (n.type == .other) error.Unsupported else error.TypeMismatch, "EXTRACT takes a date, a timestamp, a time or an interval");
        if (!field.of(n.type)) return p.fail(error.Unsupported, "a field EXTRACT does not have for this type");
        const args = try p.arena.alloc(*const Node, 1);
        args[0] = n;
        return p.node(.numeric, .{ .call = .{ .func = .extract, .args = args, .field = field } });
    }
};
