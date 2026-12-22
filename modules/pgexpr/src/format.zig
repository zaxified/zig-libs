// SPDX-License-Identifier: MIT

//! `to_char`, `to_number`, `to_date` and `to_timestamp`: the template language of
//! PostgreSQL's `src/backend/utils/adt/formatting.c` (REL_17_STABLE, under the
//! PostgreSQL Licence), ported function by function so that its quirks come with
//! it: the order of the keywords, the suffixes that vanish when no keyword follows,
//! `to_date`'s leniency, the fixed-width and `FM` readings, the `#` overflow fill.
//!
//! What the server reads from the locale is fixed here: numbers use the C locale
//! (`.` for `D`, `,` for `G`, `-` and `+` for `S`), dates use English names and
//! ISO's `DateStyle` is not asked. What cannot be fixed is refused with
//! `error.Unsupported`: `L` (the currency symbol), `TM` where it picks a localized
//! name, and `TZ`/`tz` when reading, which looks into the server's list of time
//! zone abbreviations.
//!
//! Errors: 22007 and 22P02 are `InvalidText`, 22008 and 22003 `OutOfRange`; the
//! syntax errors of a number template (42601) are `InvalidText` as well, which is
//! what a template read at run time can give (a constant one could be refused
//! while compiling, but the server does not fail a call with a NULL argument).

const std = @import("std");
const Allocator = std.mem.Allocator;
const BigDecimal = @import("decimal").BigDecimal;
const datefmt = @import("datefmt");
const datetime = @import("datetime.zig");

pub const Error = error{
    /// 22007, 22P02, and 42601 of a number template.
    InvalidText,
    /// 22008, 22003.
    OutOfRange,
    /// 22009, 0A000, and what depends on a setting this module fixes.
    Unsupported,
    OutOfMemory,
};

const List = std.ArrayList(u8);

// ---- the key words ---------------------------------------------------------

const Mode = enum { none, gregorian, isoweek };

const D = enum {
    A_D,
    A_M,
    AD,
    AM,
    B_C,
    BC,
    CC,
    DAY,
    DDD,
    DD,
    DY,
    Day,
    Dy,
    D,
    FF1,
    FF2,
    FF3,
    FF4,
    FF5,
    FF6,
    FX,
    HH24,
    HH12,
    HH,
    IDDD,
    ID,
    IW,
    IYYY,
    IYY,
    IY,
    I,
    J,
    MI,
    MM,
    MONTH,
    MON,
    MS,
    Month,
    Mon,
    OF,
    P_M,
    PM,
    Q,
    RM,
    SSSS,
    SS,
    TZH,
    TZM,
    TZ,
    US,
    WW,
    W,
    Y_YYY,
    YYYY,
    YYY,
    YY,
    Y,
    a_d,
    a_m,
    ad,
    am,
    b_c,
    bc,
    day,
    dy,
    mon,
    month,
    p_m,
    pm,
    rm,
    tz,
    ddd_, // ddd_ is never used
};

const DKey = struct { name: []const u8, id: D, digit: bool, mode: Mode };

fn dk(name: []const u8, id: D, digit: bool, mode: Mode) DKey {
    return .{ .name = name, .id = id, .digit = digit, .mode = mode };
}

/// The table of `DCH_keywords`, in the server's order: the first one that is a prefix wins.
const dch_keys = [_]DKey{
    dk("A.D.", .A_D, false, .none),      dk("A.M.", .A_M, false, .none),         dk("AD", .AD, false, .none),            dk("AM", .AM, false, .none),
    dk("B.C.", .B_C, false, .none),      dk("BC", .BC, false, .none),            dk("CC", .CC, true, .none),             dk("DAY", .DAY, false, .none),
    dk("DDD", .DDD, true, .gregorian),   dk("DD", .DD, true, .gregorian),        dk("DY", .DY, false, .none),            dk("Day", .Day, false, .none),
    dk("Dy", .Dy, false, .none),         dk("D", .D, true, .gregorian),          dk("FF1", .FF1, true, .none),           dk("FF2", .FF2, true, .none),
    dk("FF3", .FF3, true, .none),        dk("FF4", .FF4, true, .none),           dk("FF5", .FF5, true, .none),           dk("FF6", .FF6, true, .none),
    dk("FX", .FX, false, .none),         dk("HH24", .HH24, true, .none),         dk("HH12", .HH12, true, .none),         dk("HH", .HH, true, .none),
    dk("IDDD", .IDDD, true, .isoweek),   dk("ID", .ID, true, .isoweek),          dk("IW", .IW, true, .isoweek),          dk("IYYY", .IYYY, true, .isoweek),
    dk("IYY", .IYY, true, .isoweek),     dk("IY", .IY, true, .isoweek),          dk("I", .I, true, .isoweek),            dk("J", .J, true, .none),
    dk("MI", .MI, true, .none),          dk("MM", .MM, true, .gregorian),        dk("MONTH", .MONTH, false, .gregorian), dk("MON", .MON, false, .gregorian),
    dk("MS", .MS, true, .none),          dk("Month", .Month, false, .gregorian), dk("Mon", .Mon, false, .gregorian),     dk("OF", .OF, false, .none),
    dk("P.M.", .P_M, false, .none),      dk("PM", .PM, false, .none),            dk("Q", .Q, true, .none),               dk("RM", .RM, false, .gregorian),
    dk("SSSSS", .SSSS, true, .none),     dk("SSSS", .SSSS, true, .none),         dk("SS", .SS, true, .none),             dk("TZH", .TZH, false, .none),
    dk("TZM", .TZM, true, .none),        dk("TZ", .TZ, false, .none),            dk("US", .US, true, .none),             dk("WW", .WW, true, .gregorian),
    dk("W", .W, true, .gregorian),       dk("Y,YYY", .Y_YYY, true, .gregorian),  dk("YYYY", .YYYY, true, .gregorian),    dk("YYY", .YYY, true, .gregorian),
    dk("YY", .YY, true, .gregorian),     dk("Y", .Y, true, .gregorian),          dk("a.d.", .a_d, false, .none),         dk("a.m.", .a_m, false, .none),
    dk("ad", .ad, false, .none),         dk("am", .am, false, .none),            dk("b.c.", .b_c, false, .none),         dk("bc", .bc, false, .none),
    dk("cc", .CC, true, .none),          dk("day", .day, false, .none),          dk("ddd", .DDD, true, .gregorian),      dk("dd", .DD, true, .gregorian),
    dk("dy", .dy, false, .none),         dk("d", .D, true, .gregorian),          dk("ff1", .FF1, true, .none),           dk("ff2", .FF2, true, .none),
    dk("ff3", .FF3, true, .none),        dk("ff4", .FF4, true, .none),           dk("ff5", .FF5, true, .none),           dk("ff6", .FF6, true, .none),
    dk("fx", .FX, false, .none),         dk("hh24", .HH24, true, .none),         dk("hh12", .HH12, true, .none),         dk("hh", .HH, true, .none),
    dk("iddd", .IDDD, true, .isoweek),   dk("id", .ID, true, .isoweek),          dk("iw", .IW, true, .isoweek),          dk("iyyy", .IYYY, true, .isoweek),
    dk("iyy", .IYY, true, .isoweek),     dk("iy", .IY, true, .isoweek),          dk("i", .I, true, .isoweek),            dk("j", .J, true, .none),
    dk("mi", .MI, true, .none),          dk("mm", .MM, true, .gregorian),        dk("month", .month, false, .gregorian), dk("mon", .mon, false, .gregorian),
    dk("ms", .MS, true, .none),          dk("of", .OF, false, .none),            dk("p.m.", .p_m, false, .none),         dk("pm", .pm, false, .none),
    dk("q", .Q, true, .none),            dk("rm", .rm, false, .gregorian),       dk("sssss", .SSSS, true, .none),        dk("ssss", .SSSS, true, .none),
    dk("ss", .SS, true, .none),          dk("tzh", .TZH, false, .none),          dk("tzm", .TZM, true, .none),           dk("tz", .tz, false, .none),
    dk("us", .US, true, .none),          dk("ww", .WW, true, .gregorian),        dk("w", .W, true, .gregorian),          dk("y,yyy", .Y_YYY, true, .gregorian),
    dk("yyyy", .YYYY, true, .gregorian), dk("yyy", .YYY, true, .gregorian),      dk("yy", .YY, true, .gregorian),        dk("y", .Y, true, .gregorian),
};

const N = enum { COMMA, DEC, @"0", @"9", B, C, D, E, FM, G, L, MI, PL, PR, RN, SG, SP, S, TH, V, rn, th };

const NKey = struct { name: []const u8, id: N };

fn nk(name: []const u8, id: N) NKey {
    return .{ .name = name, .id = id };
}

const num_keys = [_]NKey{
    nk(",", .COMMA), nk(".", .DEC), nk("0", .@"0"), nk("9", .@"9"), nk("B", .B),   nk("C", .C),   nk("D", .D),   nk("EEEE", .E),
    nk("FM", .FM),   nk("G", .G),   nk("L", .L),    nk("MI", .MI),  nk("PL", .PL), nk("PR", .PR), nk("RN", .RN), nk("SG", .SG),
    nk("SP", .SP),   nk("S", .S),   nk("TH", .TH),  nk("V", .V),    nk("b", .B),   nk("c", .C),   nk("d", .D),   nk("eeee", .E),
    nk("fm", .FM),   nk("g", .G),   nk("l", .L),    nk("mi", .MI),  nk("pl", .PL), nk("pr", .PR), nk("rn", .rn), nk("sg", .SG),
    nk("sp", .SP),   nk("s", .S),   nk("th", .th),  nk("v", .V),
};

// suffixes of a key word (FormatNode.suffix)
const S_FM: u8 = 1;
const S_TH: u8 = 2;
const S_th: u8 = 4;
const S_SP: u8 = 8;
const S_TM: u8 = 16;

fn S_THth(s: u8) bool {
    return s & (S_TH | S_th) != 0;
}

const Suffix = struct { name: []const u8, id: u8, prefix: bool };
const suffixes = [_]Suffix{
    .{ .name = "FM", .id = S_FM, .prefix = true },  .{ .name = "fm", .id = S_FM, .prefix = true },
    .{ .name = "TM", .id = S_TM, .prefix = true },  .{ .name = "tm", .id = S_TM, .prefix = true },
    .{ .name = "TH", .id = S_TH, .prefix = false }, .{ .name = "th", .id = S_th, .prefix = false },
    .{ .name = "SP", .id = S_SP, .prefix = false },
};

fn suffixAt(s: []const u8, prefix: bool) ?Suffix {
    for (suffixes) |x| if (x.prefix == prefix and std.mem.startsWith(u8, s, x.name)) return x;
    return null;
}

const NodeKind = enum { action, char, separator, space };

fn FNode(comptime Key: type) type {
    return struct {
        kind: NodeKind,
        /// The bytes of a character that is no key word.
        text: []const u8 = "",
        key: ?*const Key = null,
        suffix: u8 = 0,
    };
}

fn findKey(comptime Key: type, keys: []const Key, s: []const u8) ?*const Key {
    for (keys) |*k| if (std.mem.startsWith(u8, s, k.name)) return k;
    return null;
}

/// The length of the character at the start of `s` (never past its end).
fn mblen(s: []const u8) usize {
    const n = std.unicode.utf8ByteSequenceLength(s[0]) catch return 1;
    return @min(n, s.len);
}

fn isSeparator(c: u8) bool {
    return c > 0x20 and c < 0x7F and !std.ascii.isAlphanumeric(c);
}

/// C's `isspace` in the C locale and in a UTF-8 one (a byte of a multibyte character is none).
fn isSpace(c: u8) bool {
    return c == ' ' or (c >= 9 and c <= 13);
}

// ---- number descriptions -----------------------------------------------------

const F_DECIMAL: u32 = 1 << 1;
const F_LDECIMAL: u32 = 1 << 2;
const F_ZERO: u32 = 1 << 3;
const F_BLANK: u32 = 1 << 4;
const F_FILLMODE: u32 = 1 << 5;
const F_LSIGN: u32 = 1 << 6;
const F_BRACKET: u32 = 1 << 7;
const F_MINUS: u32 = 1 << 8;
const F_PLUS: u32 = 1 << 9;
const F_ROMAN: u32 = 1 << 10;
const F_MULTI: u32 = 1 << 11;
const F_PLUS_POST: u32 = 1 << 12;
const F_MINUS_POST: u32 = 1 << 13;
const F_EEEE: u32 = 1 << 14;

const LSIGN_PRE: i32 = -1;
const LSIGN_POST: i32 = 1;
const LSIGN_NONE: i32 = 0;

const Num = struct {
    pre: i32 = 0,
    post: i32 = 0,
    lsign: i32 = 0,
    flag: u32 = 0,
    pre_lsign_num: i32 = 0,
    multi: i32 = 0,
    zero_start: i32 = 0,
    zero_end: i32 = 0,
    /// A `L` was seen: the currency symbol is the locale's.
    currency: bool = false,

    fn has(n: Num, f: u32) bool {
        return n.flag & f != 0;
    }
};

/// `NUMDesc_prepare`: every refusal of it is the server's 42601.
fn numPrepare(num: *Num, key: *const NKey) Error!void {
    if (num.has(F_EEEE) and key.id != .E) return error.InvalidText;
    switch (key.id) {
        .@"9" => {
            if (num.has(F_BRACKET)) return error.InvalidText;
            if (num.has(F_MULTI)) {
                num.multi += 1;
            } else if (num.has(F_DECIMAL)) {
                num.post += 1;
            } else {
                num.pre += 1;
            }
        },
        .@"0" => {
            if (num.has(F_BRACKET)) return error.InvalidText;
            if (!num.has(F_ZERO) and !num.has(F_DECIMAL)) {
                num.flag |= F_ZERO;
                num.zero_start = num.pre + 1;
            }
            if (!num.has(F_DECIMAL)) num.pre += 1 else num.post += 1;
            num.zero_end = num.pre + num.post;
        },
        .B => if (num.pre == 0 and num.post == 0 and !num.has(F_ZERO)) {
            num.flag |= F_BLANK;
        },
        .D, .DEC => {
            if (key.id == .D) num.flag |= F_LDECIMAL;
            if (num.has(F_DECIMAL)) return error.InvalidText;
            if (num.has(F_MULTI)) return error.InvalidText;
            num.flag |= F_DECIMAL;
        },
        .FM => num.flag |= F_FILLMODE,
        .S => {
            if (num.has(F_LSIGN)) return error.InvalidText;
            if (num.has(F_PLUS) or num.has(F_MINUS) or num.has(F_BRACKET)) return error.InvalidText;
            if (!num.has(F_DECIMAL)) {
                num.lsign = LSIGN_PRE;
                num.pre_lsign_num = num.pre;
                num.flag |= F_LSIGN;
            } else if (num.lsign == LSIGN_NONE) {
                num.lsign = LSIGN_POST;
                num.flag |= F_LSIGN;
            }
        },
        .MI => {
            if (num.has(F_LSIGN)) return error.InvalidText;
            num.flag |= F_MINUS;
            if (num.has(F_DECIMAL)) num.flag |= F_MINUS_POST;
        },
        .PL => {
            if (num.has(F_LSIGN)) return error.InvalidText;
            num.flag |= F_PLUS;
            if (num.has(F_DECIMAL)) num.flag |= F_PLUS_POST;
        },
        .SG => {
            if (num.has(F_LSIGN)) return error.InvalidText;
            num.flag |= F_MINUS | F_PLUS;
        },
        .PR => {
            if (num.has(F_LSIGN) or num.has(F_PLUS) or num.has(F_MINUS)) return error.InvalidText;
            num.flag |= F_BRACKET;
        },
        .rn, .RN => num.flag |= F_ROMAN,
        .L => num.currency = true,
        .G => {},
        .V => {
            if (num.has(F_DECIMAL)) return error.InvalidText;
            num.flag |= F_MULTI;
        },
        .E => {
            if (num.has(F_EEEE)) return error.InvalidText;
            if (num.has(F_BLANK) or num.has(F_FILLMODE) or num.has(F_LSIGN) or num.has(F_BRACKET) or num.has(F_MINUS) or num.has(F_PLUS) or
                num.has(F_ROMAN) or num.has(F_MULTI)) return error.InvalidText;
            num.flag |= F_EEEE;
        },
        else => {},
    }
}

/// `parse_format`: a template as nodes. For a number template `num` is filled in.
fn parseFormat(comptime is_dch: bool, a: Allocator, str: []const u8, num: *Num) Error![]FNode(if (is_dch) DKey else NKey) {
    const Key = if (is_dch) DKey else NKey;
    const keys: []const Key = if (is_dch) &dch_keys else &num_keys;
    var out: std.ArrayList(FNode(Key)) = .empty;
    var i: usize = 0;
    while (i < str.len) {
        var suffix: u8 = 0;
        if (is_dch) if (suffixAt(str[i..], true)) |s| {
            suffix |= s.id;
            i += s.name.len;
        };
        if (i < str.len) if (findKey(Key, keys, str[i..])) |k| {
            i += k.name.len;
            if (!is_dch) try numPrepare(num, k);
            var n: FNode(Key) = .{ .kind = .action, .key = k, .suffix = suffix };
            if (is_dch and i < str.len) if (suffixAt(str[i..], false)) |s| {
                n.suffix |= s.id;
                i += s.name.len;
            };
            try out.append(a, n);
            continue;
        };
        if (i >= str.len) break;
        if (str[i] == '"') {
            // a double-quoted literal: a backslash quotes the next character
            i += 1;
            while (i < str.len) {
                if (str[i] == '"') {
                    i += 1;
                    break;
                }
                if (str[i] == '\\' and i + 1 < str.len) i += 1;
                const l = mblen(str[i..]);
                try out.append(a, .{ .kind = .char, .text = str[i..][0..l] });
                i += l;
            }
        } else {
            // outside quotes a backslash is special only before a double quote
            if (str[i] == '\\' and i + 1 < str.len and str[i + 1] == '"') i += 1;
            const l = mblen(str[i..]);
            const kind: NodeKind = if (is_dch and isSeparator(str[i])) .separator else if (isSpace(str[i])) .space else .char;
            try out.append(a, .{ .kind = kind, .text = str[i..][0..l] });
            i += l;
        }
    }
    return out.items;
}

// ---- printf in the C way -----------------------------------------------------

/// `%0*d`: at least `width` characters, a sign counted, zeros between sign and digits.
fn putPadded(out: *List, a: Allocator, v: i64, width: i32) Error!void {
    var buf: [24]u8 = undefined;
    var n: usize = 0;
    var m: u64 = @abs(v);
    while (true) {
        buf[buf.len - 1 - n] = @intCast('0' + m % 10);
        n += 1;
        m /= 10;
        if (m == 0) break;
    }
    const digits = buf[buf.len - n ..];
    const neg = v < 0;
    const w: usize = if (width > 0) @intCast(width) else 0;
    if (neg) try out.append(a, '-');
    const have = n + @intFromBool(neg);
    if (w > have) try out.appendNTimes(a, '0', w - have);
    try out.appendSlice(a, digits);
}

/// `%*s` with a negative width: padded with blanks on the right.
fn putLeft(out: *List, a: Allocator, s: []const u8, width: usize) Error!void {
    try out.appendSlice(a, s);
    if (s.len < width) try out.appendNTimes(a, ' ', width - s.len);
}

/// `get_th`: ST, ND, RD or TH of the number that ends the text.
fn getTh(num: []const u8, upper: bool) Error![]const u8 {
    if (num.len == 0 or !std.ascii.isDigit(num[num.len - 1])) return error.InvalidText;
    var last = num[num.len - 1];
    if (num.len > 1 and num[num.len - 2] == '1') last = 0;
    const i: usize = switch (last) {
        '1' => 0,
        '2' => 1,
        '3' => 2,
        else => 3,
    };
    return if (upper) ([_][]const u8{ "ST", "ND", "RD", "TH" })[i] else ([_][]const u8{ "st", "nd", "rd", "th" })[i];
}

// ---- the calendar, with the server's int arithmetic ----------------------------

fn date2j(y0: i32, m0: i32, d: i32) i32 {
    var y = y0;
    var m = m0;
    if (m > 2) {
        m +%= 1;
        y +%= 4800;
    } else {
        m +%= 13;
        y +%= 4799;
    }
    const century = @divTrunc(y, 100);
    var julian: i32 = y *% 365 -% 32167;
    julian +%= @divTrunc(y, 4) -% century +% @divTrunc(century, 4);
    julian +%= @divTrunc(7834 *% m, 256) +% d;
    return julian;
}

const Ymd = struct { year: i32, mon: i32, mday: i32 };

fn j2date(jd: i32) Ymd {
    var julian: u32 = @bitCast(jd);
    julian +%= 32044;
    var quad: u32 = julian / 146097;
    const extra: u32 = (julian -% quad *% 146097) *% 4 +% 3;
    julian +%= 60 +% quad *% 3 +% extra / 146097;
    quad = julian / 1461;
    julian -%= quad *% 1461;
    var y: i32 = @bitCast(julian *% 4 / 1461);
    julian = (if (y != 0) (julian +% 305) % 365 else (julian +% 306) % 366) +% 123;
    y +%= @as(i32, @bitCast(quad *% 4));
    const year = y -% 4800;
    quad = julian *% 2141 / 65536;
    const day: i32 = @bitCast(julian -% 7834 *% quad / 256);
    const month: i32 = @intCast((quad +% 10) % 12 + 1);
    return .{ .year = year, .mon = month, .mday = day };
}

fn j2day(date: i32) i32 {
    var d = date +% 1;
    d = @rem(d, 7);
    if (d < 0) d += 7;
    return d;
}

fn isoweek2j(year: i32, week: i32) i32 {
    const day4 = date2j(year, 1, 4);
    const day0 = j2day(day4 -% 1);
    return (week -% 1) *% 7 +% (day4 -% day0);
}

fn date2isoyear(year0: i32, mon: i32, mday: i32) i32 {
    var year = year0;
    const dayn = date2j(year, mon, mday);
    var day4 = date2j(year, 1, 4);
    var day0 = j2day(day4 -% 1);
    if (dayn < day4 -% day0) {
        day4 = date2j(year -% 1, 1, 4);
        day0 = j2day(day4 -% 1);
        year -%= 1;
    }
    const result = @divTrunc(dayn -% (day4 -% day0), 7) +% 1;
    if (result >= 52) {
        day4 = date2j(year +% 1, 1, 4);
        day0 = j2day(day4 -% 1);
        if (dayn >= day4 -% day0) year +%= 1;
    }
    return year;
}

fn date2isoweek(year: i32, mon: i32, mday: i32) i32 {
    const dayn = date2j(year, mon, mday);
    var day4 = date2j(year, 1, 4);
    var day0 = j2day(day4 -% 1);
    if (dayn < day4 -% day0) {
        day4 = date2j(year -% 1, 1, 4);
        day0 = j2day(day4 -% 1);
    }
    var result = @divTrunc(dayn -% (day4 -% day0), 7) +% 1;
    if (result >= 52) {
        day4 = date2j(year +% 1, 1, 4);
        day0 = j2day(day4 -% 1);
        if (dayn >= day4 -% day0) result = @divTrunc(dayn -% (day4 -% day0), 7) +% 1;
    }
    return result;
}

fn date2isoyearday(year: i32, mon: i32, mday: i32) i32 {
    return date2j(year, mon, mday) -% isoweek2j(date2isoyear(year, mon, mday), 1) +% 1;
}

fn isLeap(y: i32) bool {
    return @rem(y, 4) == 0 and (@rem(y, 100) != 0 or @rem(y, 400) == 0);
}

// ---- to_char of a date or time -----------------------------------------------

const months_full = [_][]const u8{ "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December" };
const months_abbr = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
const days_full = [_][]const u8{ "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday" };
const days_abbr = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
const rm_upper = [_][]const u8{ "XII", "XI", "X", "IX", "VIII", "VII", "VI", "V", "IV", "III", "II", "I" };
const rm_lower = [_][]const u8{ "xii", "xi", "x", "ix", "viii", "vii", "vi", "v", "iv", "iii", "ii", "i" };

/// What `DCH_to_char` reads: a broken-down time.
pub const Tm = struct {
    year: i32 = 0,
    mon: i32 = 1,
    mday: i32 = 1,
    hour: i64 = 0,
    min: i32 = 0,
    sec: i32 = 0,
    wday: i32 = 0,
    yday: i32 = 0,
    /// Seconds east of UTC, and the zone's abbreviation (null: none).
    gmtoff: i32 = 0,
    tzn: ?[]const u8 = null,
    fsec: i32 = 0,
    is_interval: bool = false,
};

fn adjustYear(year: i32, is_interval: bool) i32 {
    return if (is_interval) year else if (year <= 0) -%(year -% 1) else year;
}

fn lowerAscii(a: Allocator, s: []const u8) Error![]u8 {
    const r = try a.dupe(u8, s);
    for (r) |*c| c.* = std.ascii.toLower(c.*);
    return r;
}

fn upperAscii(a: Allocator, s: []const u8) Error![]u8 {
    const r = try a.dupe(u8, s);
    for (r) |*c| c.* = std.ascii.toUpper(c.*);
    return r;
}

fn dchToChar(a: Allocator, nodes: []const FNode(DKey), tm: Tm) Error![]const u8 {
    var out: List = .empty;
    const is_interval = tm.is_interval;
    for (nodes) |n| {
        if (n.kind != .action) {
            try out.appendSlice(a, n.text);
            continue;
        }
        const key = n.key.?;
        const fm = n.suffix & S_FM != 0;
        const start = out.items.len;
        var th = true;
        switch (key.id) {
            .A_M, .P_M => {
                th = false;
                try out.appendSlice(a, if (@rem(tm.hour, 24) >= 12) "P.M." else "A.M.");
            },
            .AM, .PM => {
                th = false;
                try out.appendSlice(a, if (@rem(tm.hour, 24) >= 12) "PM" else "AM");
            },
            .a_m, .p_m => {
                th = false;
                try out.appendSlice(a, if (@rem(tm.hour, 24) >= 12) "p.m." else "a.m.");
            },
            .am, .pm => {
                th = false;
                try out.appendSlice(a, if (@rem(tm.hour, 24) >= 12) "pm" else "am");
            },
            .HH, .HH12 => {
                const r = @rem(tm.hour, 12);
                try putPadded(&out, a, if (r == 0) 12 else r, if (fm) 0 else if (tm.hour >= 0) 2 else 3);
            },
            .HH24 => try putPadded(&out, a, tm.hour, if (fm) 0 else if (tm.hour >= 0) 2 else 3),
            .MI => try putPadded(&out, a, tm.min, if (fm) 0 else if (tm.min >= 0) 2 else 3),
            .SS => try putPadded(&out, a, tm.sec, if (fm) 0 else if (tm.sec >= 0) 2 else 3),
            .FF1 => try putPadded(&out, a, @divTrunc(tm.fsec, 100000), 1),
            .FF2 => try putPadded(&out, a, @divTrunc(tm.fsec, 10000), 2),
            .FF3, .MS => try putPadded(&out, a, @divTrunc(tm.fsec, 1000), 3),
            .FF4 => try putPadded(&out, a, @divTrunc(tm.fsec, 100), 4),
            .FF5 => try putPadded(&out, a, @divTrunc(tm.fsec, 10), 5),
            .FF6, .US => try putPadded(&out, a, tm.fsec, 6),
            .SSSS => try putPadded(&out, a, @as(i32, @truncate(tm.hour)) *% 3600 +% tm.min *% 60 +% tm.sec, 0),
            .tz, .TZ => {
                if (is_interval) return error.InvalidText;
                th = false;
                if (tm.tzn) |z| {
                    if (z.len > key.name.len * 12) return error.OutOfRange;
                    try out.appendSlice(a, if (key.id == .tz) try lowerAscii(a, z) else z);
                }
            },
            .TZH => {
                if (is_interval) return error.InvalidText;
                th = false;
                try out.append(a, if (tm.gmtoff >= 0) '+' else '-');
                try putPadded(&out, a, @divTrunc(@as(i64, @abs(tm.gmtoff)), 3600), 2);
            },
            .TZM => {
                if (is_interval) return error.InvalidText;
                th = false;
                try putPadded(&out, a, @divTrunc(@rem(@as(i64, @abs(tm.gmtoff)), 3600), 60), 2);
            },
            .OF => {
                if (is_interval) return error.InvalidText;
                th = false;
                try out.append(a, if (tm.gmtoff >= 0) '+' else '-');
                const g: i64 = @abs(tm.gmtoff);
                try putPadded(&out, a, @divTrunc(g, 3600), if (fm) 0 else 2);
                if (@rem(g, 3600) != 0) {
                    try out.append(a, ':');
                    try putPadded(&out, a, @divTrunc(@rem(g, 3600), 60), 2);
                }
            },
            .A_D, .B_C => {
                if (is_interval) return error.InvalidText;
                th = false;
                try out.appendSlice(a, if (tm.year <= 0) "B.C." else "A.D.");
            },
            .AD, .BC => {
                if (is_interval) return error.InvalidText;
                th = false;
                try out.appendSlice(a, if (tm.year <= 0) "BC" else "AD");
            },
            .a_d, .b_c => {
                if (is_interval) return error.InvalidText;
                th = false;
                try out.appendSlice(a, if (tm.year <= 0) "b.c." else "a.d.");
            },
            .ad, .bc => {
                if (is_interval) return error.InvalidText;
                th = false;
                try out.appendSlice(a, if (tm.year <= 0) "bc" else "ad");
            },
            .MONTH, .Month, .month, .MON, .Mon, .mon => {
                if (is_interval) return error.InvalidText;
                th = false;
                if (n.suffix & S_TM != 0) return error.Unsupported;
                if (tm.mon == 0) continue;
                const idx: usize = @intCast(tm.mon - 1);
                switch (key.id) {
                    .MONTH => try putLeft(&out, a, try upperAscii(a, months_full[idx]), if (fm) 0 else 9),
                    .Month => try putLeft(&out, a, months_full[idx], if (fm) 0 else 9),
                    .month => try putLeft(&out, a, try lowerAscii(a, months_full[idx]), if (fm) 0 else 9),
                    .MON => try out.appendSlice(a, try upperAscii(a, months_abbr[idx])),
                    .Mon => try out.appendSlice(a, months_abbr[idx]),
                    else => try out.appendSlice(a, try lowerAscii(a, months_abbr[idx])),
                }
            },
            .MM => try putPadded(&out, a, tm.mon, if (fm) 0 else if (tm.mon >= 0) 2 else 3),
            .DAY, .Day, .day, .DY, .Dy, .dy => {
                if (is_interval) return error.InvalidText;
                th = false;
                if (n.suffix & S_TM != 0) return error.Unsupported;
                const idx: usize = @intCast(tm.wday);
                switch (key.id) {
                    .DAY => try putLeft(&out, a, try upperAscii(a, days_full[idx]), if (fm) 0 else 9),
                    .Day => try putLeft(&out, a, days_full[idx], if (fm) 0 else 9),
                    .day => try putLeft(&out, a, try lowerAscii(a, days_full[idx]), if (fm) 0 else 9),
                    .DY => try out.appendSlice(a, try upperAscii(a, days_abbr[idx])),
                    .Dy => try out.appendSlice(a, days_abbr[idx]),
                    else => try out.appendSlice(a, try lowerAscii(a, days_abbr[idx])),
                }
            },
            .DDD => try putPadded(&out, a, tm.yday, if (fm) 0 else 3),
            .IDDD => try putPadded(&out, a, date2isoyearday(tm.year, tm.mon, tm.mday), if (fm) 0 else 3),
            .DD => try putPadded(&out, a, tm.mday, if (fm) 0 else 2),
            .D => {
                if (is_interval) return error.InvalidText;
                try putPadded(&out, a, tm.wday + 1, 0);
            },
            .ID => {
                if (is_interval) return error.InvalidText;
                try putPadded(&out, a, if (tm.wday == 0) 7 else tm.wday, 0);
            },
            .WW => try putPadded(&out, a, @divTrunc(tm.yday -% 1, 7) +% 1, if (fm) 0 else 2),
            .IW => try putPadded(&out, a, date2isoweek(tm.year, tm.mon, tm.mday), if (fm) 0 else 2),
            .Q => {
                if (tm.mon == 0) continue;
                try putPadded(&out, a, @divTrunc(tm.mon - 1, 3) + 1, 0);
            },
            .CC => {
                const i: i32 = if (is_interval) @divTrunc(tm.year, 100) else if (tm.year > 0) @divTrunc(tm.year - 1, 100) + 1 else @divTrunc(tm.year, 100) - 1;
                if (i <= 99 and i >= -99) {
                    try putPadded(&out, a, i, if (fm) 0 else if (i >= 0) 2 else 3);
                } else try putPadded(&out, a, i, 0);
            },
            .Y_YYY => {
                const adj = adjustYear(tm.year, is_interval);
                const i = @divTrunc(adj, 1000);
                try putPadded(&out, a, i, 0);
                try out.append(a, ',');
                try putPadded(&out, a, adj -% i *% 1000, 3);
            },
            .YYYY, .IYYY => {
                const y = adjustYear(if (key.id == .YYYY) tm.year else date2isoyear(tm.year, tm.mon, tm.mday), is_interval);
                const adj = adjustYear(tm.year, is_interval);
                try putPadded(&out, a, y, if (fm) 0 else if (adj >= 0) 4 else 5);
            },
            .YYY, .IYY => {
                const y = adjustYear(if (key.id == .YYY) tm.year else date2isoyear(tm.year, tm.mon, tm.mday), is_interval);
                const adj = adjustYear(tm.year, is_interval);
                try putPadded(&out, a, @rem(y, 1000), if (fm) 0 else if (adj >= 0) 3 else 4);
            },
            .YY, .IY => {
                const y = adjustYear(if (key.id == .YY) tm.year else date2isoyear(tm.year, tm.mon, tm.mday), is_interval);
                const adj = adjustYear(tm.year, is_interval);
                try putPadded(&out, a, @rem(y, 100), if (fm) 0 else if (adj >= 0) 2 else 3);
            },
            .Y, .I => {
                const y = adjustYear(if (key.id == .Y) tm.year else date2isoyear(tm.year, tm.mon, tm.mday), is_interval);
                try putPadded(&out, a, @rem(y, 10), 1);
            },
            .RM, .rm => {
                th = false;
                if (tm.mon == 0 and tm.year == 0) continue;
                const names: []const []const u8 = if (key.id == .RM) &rm_upper else &rm_lower;
                const mon: usize = if (tm.mon == 0)
                    (if (tm.year >= 0) 0 else 11)
                else if (tm.mon < 0)
                    @intCast(-1 * (tm.mon + 1))
                else
                    @intCast(12 - tm.mon);
                try putLeft(&out, a, names[mon], if (fm) 0 else 4);
            },
            .W => try putPadded(&out, a, @divTrunc(tm.mday - 1, 7) + 1, 0),
            .J => try putPadded(&out, a, date2j(tm.year, tm.mon, tm.mday), 0),
            .FX, .ddd_ => th = false,
        }
        if (th and S_THth(n.suffix)) {
            const suffix = try getTh(out.items[start..], n.suffix & S_TH != 0);
            try out.appendSlice(a, suffix);
        }
    }
    return out.items;
}

fn parseDch(a: Allocator, fmt: []const u8) Error![]const FNode(DKey) {
    var none: Num = .{};
    return parseFormat(true, a, fmt, &none);
}

/// `to_char(timestamp [with time zone], text)`: `t` is the wall clock in microseconds
/// since 2000-01-01; `zone` the offset east of UTC in seconds and the abbreviation of a
/// timestamptz. An empty template is NULL.
/// Zone of a timestamptz value: the UTC offset in seconds and its abbreviation.
pub const ZoneInfo = struct { off: i32, abbr: []const u8 };

pub fn timestampToChar(a: Allocator, t: i64, zone: ?ZoneInfo, fmt: []const u8) Error!?[]const u8 {
    if (fmt.len == 0) return null;
    const day = datetime.dayOf(t);
    const ymd = datefmt.epochDayToYmd(day);
    const tod = @mod(t, datetime.usecs_per_day);
    const year: i32 = ymd.year;
    const thisdate = date2j(year, @intCast(ymd.month), @intCast(ymd.day));
    var tm: Tm = .{
        .year = year,
        .mon = @intCast(ymd.month),
        .mday = @intCast(ymd.day),
        .hour = @divTrunc(tod, 3_600_000_000),
        .min = @intCast(@rem(@divTrunc(tod, 60_000_000), 60)),
        .sec = @intCast(@rem(@divTrunc(tod, 1_000_000), 60)),
        .fsec = @intCast(@rem(tod, 1_000_000)),
        .wday = @rem(thisdate + 1, 7),
        .yday = thisdate - date2j(year, 1, 1) + 1,
    };
    if (zone) |z| {
        tm.gmtoff = z.off;
        tm.tzn = z.abbr;
    }
    return try dchToChar(a, try parseDch(a, fmt), tm);
}

/// `to_char(interval, text)` (and of a time, which the server converts to one).
pub fn intervalToChar(a: Allocator, iv: datetime.Interval, fmt: []const u8) Error!?[]const u8 {
    if (fmt.len == 0) return null;
    var time = iv.micros;
    const hours = @divTrunc(time, 3_600_000_000);
    time -= hours * 3_600_000_000;
    const mins = @divTrunc(time, 60_000_000);
    time -= mins * 60_000_000;
    const secs = @divTrunc(time, 1_000_000);
    time -= secs * 1_000_000;
    var tm: Tm = .{
        .is_interval = true,
        .year = @divTrunc(iv.months, 12),
        .mon = @rem(iv.months, 12),
        .mday = iv.days,
        .hour = hours,
        .min = @intCast(mins),
        .sec = @intCast(secs),
        .fsec = @intCast(time),
    };
    tm.yday = (tm.year *% 12 +% tm.mon) *% 30 +% tm.mday;
    return try dchToChar(a, try parseDch(a, fmt), tm);
}

// ---- reading a date or time --------------------------------------------------

const TmFromChar = struct {
    mode: Mode = .none,
    hh: i32 = 0,
    pm: i32 = 0,
    mi: i32 = 0,
    ss: i32 = 0,
    ssss: i32 = 0,
    d: i32 = 0,
    dd: i32 = 0,
    ddd: i32 = 0,
    mm: i32 = 0,
    ms: i32 = 0,
    year: i32 = 0,
    bc: i32 = 0,
    ww: i32 = 0,
    w: i32 = 0,
    cc: i32 = 0,
    j: i32 = 0,
    us: i32 = 0,
    yysz: i32 = 0,
    clock12: bool = false,
    tzsign: i32 = 0,
    tzh: i32 = 0,
    tzm: i32 = 0,
    ff: i32 = 0,
};

fn isNextSeparator(nodes: []const FNode(DKey), at: usize) bool {
    const n = nodes[at];
    if (n.kind == .action and S_THth(n.suffix)) return true;
    // the end of the template is a non-digit separator
    if (at + 1 >= nodes.len) return true;
    const next = nodes[at + 1];
    if (next.kind == .action) return !next.key.?.digit;
    if (next.text.len == 1 and std.ascii.isDigit(next.text[0])) return false;
    return true;
}

fn adjustPartialYear(year: i32) i32 {
    if (year < 70) return year +% 2000;
    if (year < 100) return year +% 1900;
    if (year < 520) return year +% 2000;
    if (year < 1000) return year +% 1000;
    return year;
}

fn setMode(f: *TmFromChar, mode: Mode) Error!void {
    if (mode != .none) {
        if (f.mode == .none) f.mode = mode else if (f.mode != mode) return error.InvalidText;
    }
}

fn setInt(dest: *i32, value: i32) Error!void {
    if (dest.* != 0 and dest.* != value) return error.InvalidText;
    dest.* = value;
}

/// C's `strtol(s, &end, 10)` on bytes: the value clamped to a long, the length used (0 for none), and ERANGE.
fn strtol(s: []const u8) struct { value: i64, used: usize, range: bool } {
    var i: usize = 0;
    while (i < s.len and isSpace(s[i])) i += 1;
    var neg = false;
    if (i < s.len and (s[i] == '+' or s[i] == '-')) {
        neg = s[i] == '-';
        i += 1;
    }
    const first = i;
    var v: u64 = 0;
    var range = false;
    while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) {
        if (!range) {
            const next = std.math.mul(u64, v, 10) catch null;
            const sum = if (next) |x| std.math.add(u64, x, s[i] - '0') catch null else null;
            if (sum) |x| v = x else range = true;
        }
    }
    if (i == first) return .{ .value = 0, .used = 0, .range = false };
    const limit: u64 = if (neg) @as(u64, 1) << 63 else (@as(u64, 1) << 63) - 1;
    if (v > limit) range = true;
    if (range) return .{ .value = if (neg) std.math.minInt(i64) else std.math.maxInt(i64), .used = i, .range = true };
    const value: i64 = if (neg) @intCast(-@as(i128, v)) else @intCast(v);
    return .{ .value = value, .used = i, .range = false };
}

const Reader = struct {
    s: []const u8,
    i: usize = 0,

    fn rest(r: Reader) []const u8 {
        return r.s[r.i..];
    }

    fn at(r: Reader) u8 {
        return if (r.i < r.s.len) r.s[r.i] else 0;
    }

    fn done(r: Reader) bool {
        return r.i >= r.s.len;
    }

    fn skipSpaces(r: *Reader) usize {
        const from = r.i;
        while (r.i < r.s.len and isSpace(r.s[r.i])) r.i += 1;
        return r.i - from;
    }

    /// `pg_mblen_cstr` and past it.
    fn skipChar(r: *Reader) void {
        if (r.i < r.s.len) r.i += mblen(r.s[r.i..]);
    }
};

/// `from_char_parse_int_len`: the characters used, an error otherwise. `dest` may be null.
fn parseIntLen(dest: ?*i32, r: *Reader, len: usize, nodes: []const FNode(DKey), at: usize) Error!i32 {
    const n = nodes[at];
    const init = r.i;
    _ = r.skipSpaces();
    const remaining = r.rest().len;
    const copy = r.rest()[0..@min(len, remaining)];
    var result: i64 = undefined;
    var range: bool = false;
    if (n.suffix & S_FM != 0 or isNextSeparator(nodes, at)) {
        const x = strtol(r.s[init..]);
        r.i = init + x.used;
        result = x.value;
        range = x.range;
    } else {
        if (remaining < len) return error.InvalidText;
        const x = strtol(copy);
        if (x.used > 0 and x.used < len) return error.InvalidText;
        r.i += x.used;
        result = x.value;
        range = x.range;
    }
    if (r.i == init) return error.InvalidText;
    if (range or result < std.math.minInt(i32) or result > std.math.maxInt(i32)) return error.OutOfRange;
    if (dest) |d| try setInt(d, @intCast(result));
    return @intCast(r.i - init);
}

fn skipTh(r: *Reader, suffix: u8) void {
    if (S_THth(suffix)) {
        r.skipChar();
        r.skipChar();
    }
}

/// `seq_search_ascii` over the entries, and the entry's length; null for none.
fn seqSearch(r: *Reader, array: []const []const u8) ?usize {
    const name = r.rest();
    if (name.len == 0) return null;
    for (array, 0..) |e, idx| {
        if (std.ascii.toLower(e[0]) != std.ascii.toLower(name[0])) continue;
        if (name.len >= e.len and std.ascii.eqlIgnoreCase(name[0..e.len], e)) {
            r.i += e.len;
            return idx;
        }
    }
    return null;
}

const ampm_short = [_][]const u8{ "am", "pm", "AM", "PM" };
const ampm_long = [_][]const u8{ "a.m.", "p.m.", "A.M.", "P.M." };
const adbc_short = [_][]const u8{ "ad", "bc", "AD", "BC" };
const adbc_long = [_][]const u8{ "a.d.", "b.c.", "A.D.", "B.C." };

/// `DCH_from_char`.
fn dchFromChar(nodes: []const FNode(DKey), in: []const u8, out: *TmFromChar) Error!void {
    var r: Reader = .{ .s = in };
    var fx_mode = false;
    var extra_skip: i32 = 0;
    var at: usize = 0;
    while (at < nodes.len and !r.done()) : (at += 1) {
        const n = nodes[at];
        // blanks at the start and before fields are ignored outside FX mode
        if (!fx_mode and !(n.kind == .action and n.key.?.id == .FX) and (n.kind == .action or at == 0)) {
            extra_skip +%= @intCast(r.skipSpaces());
        }
        if (n.kind == .space or n.kind == .separator) {
            if (!fx_mode) {
                extra_skip -%= 1;
                if (isSpace(r.at()) or (!r.done() and isSeparator(r.at()))) {
                    r.i += 1;
                    extra_skip +%= 1;
                }
            } else {
                r.skipChar();
            }
            continue;
        } else if (n.kind != .action) {
            if (!fx_mode) {
                if (extra_skip > 0) extra_skip -%= 1 else r.skipChar();
            } else r.skipChar();
            continue;
        }
        const key = n.key.?;
        try setMode(out, key.mode);
        switch (key.id) {
            .FX => fx_mode = true,
            .A_M, .P_M, .a_m, .p_m => {
                const v = seqSearch(&r, &ampm_long) orelse return error.InvalidText;
                try setInt(&out.pm, @intCast(v % 2));
                out.clock12 = true;
            },
            .AM, .PM, .am, .pm => {
                const v = seqSearch(&r, &ampm_short) orelse return error.InvalidText;
                try setInt(&out.pm, @intCast(v % 2));
                out.clock12 = true;
            },
            .HH, .HH12 => {
                _ = try parseIntLen(&out.hh, &r, 2, nodes, at);
                out.clock12 = true;
                skipTh(&r, n.suffix);
            },
            .HH24 => {
                _ = try parseIntLen(&out.hh, &r, 2, nodes, at);
                skipTh(&r, n.suffix);
            },
            .MI => {
                _ = try parseIntLen(&out.mi, &r, key.name.len, nodes, at);
                skipTh(&r, n.suffix);
            },
            .SS => {
                _ = try parseIntLen(&out.ss, &r, key.name.len, nodes, at);
                skipTh(&r, n.suffix);
            },
            .MS => {
                const len = try parseIntLen(&out.ms, &r, 3, nodes, at);
                out.ms *%= if (len == 1) 100 else if (len == 2) 10 else 1;
                skipTh(&r, n.suffix);
            },
            .FF1, .FF2, .FF3, .FF4, .FF5, .FF6, .US => {
                if (key.id != .US) out.ff = @as(i32, @intCast(@backingInt(key.id) - @backingInt(D.FF1))) + 1;
                const width: usize = if (key.id == .US) 6 else @intCast(out.ff);
                const len = try parseIntLen(&out.us, &r, width, nodes, at);
                out.us *%= switch (len) {
                    1 => 100000,
                    2 => 10000,
                    3 => 1000,
                    4 => 100,
                    5 => 10,
                    else => 1,
                };
                skipTh(&r, n.suffix);
            },
            .SSSS => {
                _ = try parseIntLen(&out.ssss, &r, key.name.len, nodes, at);
                skipTh(&r, n.suffix);
            },
            // the server looks into its list of zone abbreviations
            .tz, .TZ => return error.Unsupported,
            .OF, .TZH => {
                if (r.at() == '+' or r.at() == '-' or r.at() == ' ') {
                    out.tzsign = if (r.at() == '-') -1 else 1;
                    r.i += 1;
                } else {
                    out.tzsign = if (extra_skip > 0 and r.i > 0 and r.s[r.i - 1] == '-') -1 else 1;
                }
                _ = try parseIntLen(&out.tzh, &r, 2, nodes, at);
                if (key.id == .OF and r.at() == ':') {
                    r.i += 1;
                    _ = try parseIntLen(&out.tzm, &r, 2, nodes, at);
                }
            },
            .TZM => {
                if (out.tzsign == 0) out.tzsign = 1;
                _ = try parseIntLen(&out.tzm, &r, 2, nodes, at);
            },
            .A_D, .B_C, .a_d, .b_c => {
                const v = seqSearch(&r, &adbc_long) orelse return error.InvalidText;
                try setInt(&out.bc, @intCast(v % 2));
            },
            .AD, .BC, .ad, .bc => {
                const v = seqSearch(&r, &adbc_short) orelse return error.InvalidText;
                try setInt(&out.bc, @intCast(v % 2));
            },
            .MONTH, .Month, .month, .MON, .Mon, .mon => {
                if (n.suffix & S_TM != 0) return error.Unsupported;
                const full = key.id == .MONTH or key.id == .Month or key.id == .month;
                const v = seqSearch(&r, if (full) &months_full else &months_abbr) orelse return error.InvalidText;
                try setInt(&out.mm, @as(i32, @intCast(v)) + 1);
            },
            .MM => {
                _ = try parseIntLen(&out.mm, &r, key.name.len, nodes, at);
                skipTh(&r, n.suffix);
            },
            .DAY, .Day, .day, .DY, .Dy, .dy => {
                if (n.suffix & S_TM != 0) return error.Unsupported;
                const full = key.id == .DAY or key.id == .Day or key.id == .day;
                const v = seqSearch(&r, if (full) &days_full else &days_abbr) orelse return error.InvalidText;
                try setInt(&out.d, @intCast(v));
                out.d += 1;
            },
            .DDD => {
                _ = try parseIntLen(&out.ddd, &r, key.name.len, nodes, at);
                skipTh(&r, n.suffix);
            },
            .IDDD => {
                _ = try parseIntLen(&out.ddd, &r, 3, nodes, at);
                skipTh(&r, n.suffix);
            },
            .DD => {
                _ = try parseIntLen(&out.dd, &r, key.name.len, nodes, at);
                skipTh(&r, n.suffix);
            },
            .D => {
                _ = try parseIntLen(&out.d, &r, key.name.len, nodes, at);
                skipTh(&r, n.suffix);
            },
            .ID => {
                _ = try parseIntLen(&out.d, &r, 1, nodes, at);
                out.d += 1;
                if (out.d > 7) out.d = 1;
                skipTh(&r, n.suffix);
            },
            .WW, .IW => {
                _ = try parseIntLen(&out.ww, &r, key.name.len, nodes, at);
                skipTh(&r, n.suffix);
            },
            .Q => {
                _ = try parseIntLen(null, &r, key.name.len, nodes, at);
                skipTh(&r, n.suffix);
            },
            .CC => {
                _ = try parseIntLen(&out.cc, &r, key.name.len, nodes, at);
                skipTh(&r, n.suffix);
            },
            .Y_YYY => {
                // sscanf(s, "%d,%03d%n")
                var p = r.i;
                while (p < in.len and isSpace(in[p])) p += 1;
                const m = strtol(in[p..]);
                if (m.used == 0) return error.InvalidText;
                p += m.used - 0;
                if (p >= in.len or in[p] != ',') return error.InvalidText;
                p += 1;
                while (p < in.len and isSpace(in[p])) p += 1;
                var q = p;
                if (q < in.len and (in[q] == '+' or in[q] == '-')) q += 1;
                const digits_from = q;
                while (q < in.len and q - p < 3 and std.ascii.isDigit(in[q])) q += 1;
                if (q == digits_from) return error.InvalidText;
                const yv = strtol(in[p..q]);
                const millennia: i32 = @truncate(m.value);
                const years: i32 = @as(i32, @truncate(yv.value)) +% millennia *% 1000;
                try setInt(&out.year, years);
                out.yysz = 4;
                r.i = q;
                skipTh(&r, n.suffix);
            },
            .YYYY, .IYYY => {
                _ = try parseIntLen(&out.year, &r, key.name.len, nodes, at);
                out.yysz = 4;
                skipTh(&r, n.suffix);
            },
            .YYY, .IYY, .YY, .IY, .Y, .I => {
                const len = try parseIntLen(&out.year, &r, key.name.len, nodes, at);
                if (len < 4) out.year = adjustPartialYear(out.year);
                out.yysz = switch (key.id) {
                    .YYY, .IYY => 3,
                    .YY, .IY => 2,
                    else => 1,
                };
                skipTh(&r, n.suffix);
            },
            .RM, .rm => {
                const v = seqSearch(&r, &rm_lower) orelse return error.InvalidText;
                try setInt(&out.mm, 12 - @as(i32, @intCast(v)));
            },
            .W => {
                _ = try parseIntLen(&out.w, &r, key.name.len, nodes, at);
                skipTh(&r, n.suffix);
            },
            .J => {
                _ = try parseIntLen(&out.j, &r, key.name.len, nodes, at);
                skipTh(&r, n.suffix);
            },
            .ddd_ => {},
        }
        // blanks after fields are ignored outside FX mode
        if (!fx_mode) {
            extra_skip = @intCast(r.skipSpaces());
        }
    }
}

fn hasZoneKey(nodes: []const FNode(DKey)) bool {
    for (nodes) |n| if (n.kind == .action) switch (n.key.?.id) {
        .tz, .TZ => return true,
        else => {},
    };
    return false;
}

/// What `do_to_timestamp` gives: the broken-down time, and the fields beside it.
const Parsed = struct {
    year: i32 = 0,
    mon: i32 = 1,
    mday: i32 = 1,
    hour: i32 = 0,
    min: i32 = 0,
    sec: i32 = 0,
    fsec: i32 = 0,
    /// Places of a second the template gave (FF1 to FF6), 0 for none.
    fprec: i32 = 0,
    /// Seconds east of UTC, when the input gave an offset.
    off: ?i32 = null,
};

const M_YEAR: u32 = 1;
const M_MONTH: u32 = 2;
const M_DAY: u32 = 4;
const M_DATE: u32 = 7;

const ysum = [2][13]i32{
    .{ 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365 },
    .{ 0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335, 366 },
};
const day_tab = [2][12]i32{
    .{ 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 },
    .{ 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 },
};

fn doToTimestamp(a: Allocator, text: []const u8, fmt: []const u8) Error!Parsed {
    var f: TmFromChar = .{};
    var tm: Parsed = .{};
    var fsec: i32 = 0;
    var fmask: u32 = 0;
    if (fmt.len > 0) {
        const nodes = try parseDch(a, fmt);
        if (hasZoneKey(nodes)) return error.Unsupported;
        try dchFromChar(nodes, text, &f);
    }
    if (f.ssss != 0) {
        var x = f.ssss;
        tm.hour = @divTrunc(x, 3600);
        x = @rem(x, 3600);
        tm.min = @divTrunc(x, 60);
        x = @rem(x, 60);
        tm.sec = x;
    }
    if (f.ss != 0) tm.sec = f.ss;
    if (f.mi != 0) tm.min = f.mi;
    if (f.hh != 0) tm.hour = f.hh;
    if (f.clock12) {
        if (tm.hour < 1 or tm.hour > 12) return error.InvalidText;
        if (f.pm != 0 and tm.hour < 12) {
            tm.hour += 12;
        } else if (f.pm == 0 and tm.hour == 12) {
            tm.hour = 0;
        }
    }
    if (f.year != 0) {
        // CC with a year of at most two digits: the year is the century's low-order digits
        if (f.cc != 0 and f.yysz <= 2) {
            if (f.bc != 0) f.cc = -%f.cc;
            tm.year = @rem(f.year, 100);
            if (tm.year != 0) {
                if (f.cc >= 0) {
                    tm.year +%= (f.cc -% 1) *% 100;
                } else tm.year = (f.cc +% 1) *% 100 -% tm.year +% 1;
            } else {
                tm.year = f.cc *% 100 +% (if (f.cc >= 0) @as(i32, 0) else 1);
            }
        } else {
            tm.year = f.year;
            if (f.bc != 0) tm.year = -%tm.year;
            if (tm.year < 0) tm.year +%= 1;
        }
        fmask |= M_YEAR;
    } else if (f.cc != 0) {
        if (f.bc != 0) f.cc = -%f.cc;
        tm.year = if (f.cc >= 0) (f.cc -% 1) *% 100 +% 1 else f.cc *% 100 +% 1;
        fmask |= M_YEAR;
    }
    if (f.j != 0) {
        const d = j2date(f.j);
        tm.year = d.year;
        tm.mon = d.mon;
        tm.mday = d.mday;
        fmask |= M_DATE;
    }
    if (f.ww != 0) {
        if (f.mode == .isoweek) {
            // without a weekday the date stays at the Monday of the week
            var jday = isoweek2j(tm.year, f.ww);
            if (f.d != 0) {
                if (f.d > 1) jday +%= f.d -% 2 else jday +%= 6;
            }
            const d = j2date(jday);
            tm.year = d.year;
            tm.mon = d.mon;
            tm.mday = d.mday;
            fmask |= M_DATE;
        } else f.ddd = (f.ww -% 1) *% 7 +% 1;
    }
    if (f.w != 0) f.dd = (f.w -% 1) *% 7 +% 1;
    if (f.dd != 0) {
        tm.mday = f.dd;
        fmask |= M_DAY;
    }
    if (f.mm != 0) {
        tm.mon = f.mm;
        fmask |= M_MONTH;
    }
    if (f.ddd != 0 and (tm.mon <= 1 or tm.mday <= 1)) {
        if (tm.year == 0 and f.bc == 0) return error.InvalidText;
        if (f.mode == .isoweek) {
            const j0 = isoweek2j(tm.year, 1) -% 1;
            const d = j2date(j0 +% f.ddd);
            tm.year = d.year;
            tm.mon = d.mon;
            tm.mday = d.mday;
            fmask |= M_DATE;
        } else {
            const y = &ysum[@intFromBool(isLeap(tm.year))];
            var i: usize = 1;
            while (i <= 12) : (i += 1) {
                if (f.ddd <= y[i]) break;
            }
            if (tm.mon <= 1) tm.mon = @intCast(i);
            if (tm.mday <= 1) tm.mday = f.ddd -% y[i - 1];
            fmask |= M_MONTH | M_DAY;
        }
    }
    if (f.ms != 0) fsec +%= f.ms *% 1000;
    if (f.us != 0) fsec +%= f.us;
    tm.fprec = f.ff;
    if (fmask != 0) {
        // ValidateDate with a year that is right as it is
        if (fmask & M_MONTH != 0 and (tm.mon < 1 or tm.mon > 12)) return error.OutOfRange;
        if (fmask & M_DAY != 0 and (tm.mday < 1 or tm.mday > 31)) return error.OutOfRange;
        if (fmask & M_DATE == M_DATE and tm.mday > day_tab[@intFromBool(isLeap(tm.year))][@intCast(tm.mon - 1)]) return error.OutOfRange;
    }
    if (tm.hour < 0 or tm.hour >= 24 or tm.min < 0 or tm.min >= 60 or tm.sec < 0 or tm.sec >= 60 or fsec < 0 or fsec >= 1_000_000)
        return error.OutOfRange;
    tm.fsec = fsec;
    if (f.tzsign != 0) {
        // 22009: a displacement of 16 hours or more
        if (f.tzh < 0 or f.tzh > 15 or f.tzm < 0 or f.tzm >= 60) return error.Unsupported;
        const east = (f.tzh * 60 + f.tzm) * 60;
        tm.off = if (f.tzsign > 0) east else -east;
    }
    return tm;
}

fn validJulian(y: i32, m: i32, d: i32) bool {
    return (y > -4713 or (y == -4713 and (m > 11 or (m == 11 and d >= 24)))) and y < 5874898;
}

const epoch_jdate: i32 = 2451545;

/// `to_date(text, text)`: days since 1970-01-01.
pub fn toDate(a: Allocator, text: []const u8, fmt: []const u8) Error!i64 {
    const tm = try doToTimestamp(a, text, fmt);
    if (!validJulian(tm.year, tm.mon, tm.mday)) return error.OutOfRange;
    const r = date2j(tm.year, tm.mon, tm.mday) - epoch_jdate;
    // IS_VALID_DATE: from 4714-11-24 BC to just before 5874898-06-04
    if (r < -epoch_jdate or r >= 2147483494 - epoch_jdate) return error.OutOfRange;
    return @as(i64, r) + datetime.epoch_day;
}

/// `to_timestamp(text, text)`: the instant, in microseconds since 2000-01-01 UTC. An offset
/// in the text decides; else the session's zone does (null: `Unsupported`).
pub fn toTimestamp(a: Allocator, text: []const u8, fmt: []const u8, zone: ?*const datetime.Zone) Error!i64 {
    const tm = try doToTimestamp(a, text, fmt);
    // tm2timestamp
    if (!validJulian(tm.year, tm.mon, tm.mday)) return error.OutOfRange;
    const date: i64 = @as(i64, date2j(tm.year, tm.mon, tm.mday)) - epoch_jdate;
    const time: i64 = ((@as(i64, tm.hour) * 60 + tm.min) * 60 + tm.sec) * 1_000_000 + tm.fsec;
    const days = std.math.mul(i64, date, datetime.usecs_per_day) catch return error.OutOfRange;
    const local = std.math.add(i64, days, time) catch return error.OutOfRange;
    if ((local < 0 and date >= 0) or (local >= 0 and date < 0)) return error.OutOfRange;
    var result: i64 = undefined;
    if (tm.off) |east| {
        result = local - @as(i64, east) * 1_000_000;
        _ = datetime.inRange(result) catch return error.OutOfRange;
    } else {
        result = datetime.toUtc(local, zone orelse return error.Unsupported) catch |e| return switch (e) {
            error.OutOfRange => error.OutOfRange,
            else => error.Unsupported,
        };
    }
    if (tm.fprec != 0) result = datetime.roundTimestamp(result, @intCast(tm.fprec)) catch return error.OutOfRange;
    return result;
}

// ---- numbers: to_char ---------------------------------------------------------

fn intToRoman(a: Allocator, number: i64) Error![]const u8 {
    if (number > 3999 or number < 1) return a.dupe(u8, "###############");
    var out: List = .empty;
    var buf: [12]u8 = undefined;
    var l: usize = 0;
    var m: i64 = number;
    while (m > 0) : (m = @divTrunc(m, 10)) {
        buf[buf.len - 1 - l] = @intCast('0' + @rem(m, 10));
        l += 1;
    }
    const digits = buf[buf.len - l ..];
    const rm1 = [_][]const u8{ "I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX" };
    const rm10 = [_][]const u8{ "X", "XX", "XXX", "XL", "L", "LX", "LXX", "LXXX", "XC" };
    const rm100 = [_][]const u8{ "C", "CC", "CCC", "CD", "D", "DC", "DCC", "DCCC", "CM" };
    var len = l;
    for (digits) |c| {
        defer len -= 1;
        if (c == '0') continue;
        const num: usize = c - '1';
        if (len > 3) {
            try out.appendNTimes(a, 'M', num + 1);
        } else if (len == 3) {
            try out.appendSlice(a, rm100[num]);
        } else if (len == 2) {
            try out.appendSlice(a, rm10[num]);
        } else try out.appendSlice(a, rm1[num]);
    }
    return out.items;
}

/// The state of `NUM_processor` for to_char.
const ToChar = struct {
    a: Allocator,
    num: Num,
    number: []const u8,
    number_p: usize = 0,
    out: List = .empty,
    sign: u8,
    sign_wrote: bool = false,
    num_count: i32 = 0,
    num_in: bool = false,
    num_curr: i32 = 0,
    out_pre_spaces: i32,
    last_relevant: ?usize = null,

    fn nat(t: ToChar, i: usize) u8 {
        return if (i < t.number.len) t.number[i] else 0;
    }

    fn predecSpace(t: ToChar) bool {
        return !t.num.has(F_ZERO) and t.number_p == 0 and t.nat(0) == '0' and t.num.post != 0;
    }

    fn put(t: *ToChar, c: u8) Error!void {
        try t.out.append(t.a, c);
    }

    fn numpart(t: *ToChar, id: N) Error!void {
        if (t.num.has(F_ROMAN)) return;
        t.num_in = false;
        // the sign, once a real digit is written; "9.9" gives " .1"
        if (!t.sign_wrote and (t.num_curr >= t.out_pre_spaces or (t.num.has(F_ZERO) and t.num.zero_start == t.num_curr)) and
            (!t.predecSpace() or (t.last_relevant != null and t.nat(t.last_relevant.?) == '.')))
        {
            if (t.num.has(F_LSIGN)) {
                if (t.num.lsign == LSIGN_PRE) {
                    try t.put(if (t.sign == '-') '-' else '+');
                    t.sign_wrote = true;
                }
            } else if (t.num.has(F_BRACKET)) {
                try t.put(if (t.sign == '+') ' ' else '<');
                t.sign_wrote = true;
            } else if (t.sign == '+') {
                if (!t.num.has(F_FILLMODE)) try t.put(' ');
                t.sign_wrote = true;
            } else if (t.sign == '-') {
                try t.put('-');
                t.sign_wrote = true;
            }
        }
        if (id == .@"9" or id == .@"0" or id == .D or id == .DEC) {
            if (t.num_curr < t.out_pre_spaces and (t.num.zero_start > t.num_curr or !t.num.has(F_ZERO))) {
                if (!t.num.has(F_FILLMODE)) try t.put(' ');
            } else if (t.num.has(F_ZERO) and t.num_curr < t.out_pre_spaces and t.num.zero_start <= t.num_curr) {
                try t.put('0');
                t.num_in = true;
            } else {
                if (t.nat(t.number_p) == '.') {
                    if (t.last_relevant == null or t.nat(t.last_relevant.?) != '.') {
                        try t.put('.');
                    } else if (t.num.has(F_FILLMODE) and t.last_relevant != null and t.nat(t.last_relevant.?) == '.') {
                        try t.put('.');
                    }
                } else {
                    if (t.last_relevant != null and t.number_p > t.last_relevant.? and id != .@"0") {
                        // the digit is dropped
                    } else if (t.predecSpace()) {
                        if (!t.num.has(F_FILLMODE)) {
                            try t.put(' ');
                        } else if (t.last_relevant != null and t.nat(t.last_relevant.?) == '.') {
                            try t.put('0');
                        }
                    } else {
                        try t.put(t.nat(t.number_p));
                        t.num_in = true;
                    }
                }
                if (t.number_p < t.number.len) t.number_p += 1;
            }
            var end = t.num_count + @as(i32, if (t.out_pre_spaces != 0) 1 else 0) + @as(i32, if (t.num.has(F_DECIMAL)) 1 else 0);
            if (t.last_relevant != null and t.last_relevant.? == t.number_p) end = t.num_curr;
            if (t.num_curr + 1 == end) {
                if (t.sign_wrote and t.num.has(F_BRACKET)) {
                    try t.put(if (t.sign == '+') ' ' else '>');
                } else if (t.num.has(F_LSIGN) and t.num.lsign == LSIGN_POST) {
                    try t.put(if (t.sign == '-') '-' else '+');
                }
            }
        }
        t.num_curr += 1;
    }
};

/// `get_last_relevant_decnum`: the last digit after the point that is no zero (or the point).
fn lastRelevant(num: []const u8) ?usize {
    const p = std.mem.findScalar(u8, num, '.') orelse return null;
    var result = p;
    for (num[p + 1 ..], p + 1..) |c, i| if (c != '0') {
        result = i;
    };
    return result;
}

/// `NUM_processor` of to_char: the template's nodes applied to the digits of the number.
fn numProcessToChar(a: Allocator, nodes: []const FNode(NKey), num0: Num, number: []const u8, out_pre_spaces: i32, sign: u8) Error![]const u8 {
    var num = num0;
    var t: ToChar = .{ .a = a, .num = num, .number = number, .sign = sign, .out_pre_spaces = out_pre_spaces };
    if (num.zero_start != 0) num.zero_start -= 1;
    if (num.has(F_EEEE)) return number;
    if (num.has(F_ROMAN)) {
        num.lsign = 0;
        num.pre_lsign_num = 0;
        num.post = 0;
        num.pre = 0;
        t.out_pre_spaces = 0;
        t.sign = 0;
        num.flag = if (num.has(F_FILLMODE)) F_FILLMODE | F_ROMAN else F_ROMAN;
    }
    if (num.has(F_PLUS) or num.has(F_MINUS)) {
        t.sign_wrote = !(num.has(F_PLUS) and !num.has(F_MINUS));
    } else {
        if (t.sign != '-') {
            if (num.has(F_FILLMODE)) num.flag &= ~F_BRACKET;
        }
        t.sign_wrote = t.sign == '+' and num.has(F_FILLMODE) and !num.has(F_LSIGN);
        if (num.lsign == LSIGN_PRE and num.pre == num.pre_lsign_num) num.lsign = LSIGN_POST;
    }
    t.num = num;
    t.num_count = num.post + num.pre - 1;
    if (num.has(F_FILLMODE) and num.has(F_DECIMAL)) {
        t.last_relevant = lastRelevant(number);
        // a '0' in the template keeps its digit
        if (t.last_relevant != null and num.zero_end > t.out_pre_spaces) {
            var last_zero_pos: i32 = @intCast(number.len);
            last_zero_pos -= 1;
            last_zero_pos = @min(last_zero_pos, num.zero_end - t.out_pre_spaces);
            const last_zero: usize = @intCast(last_zero_pos);
            if (t.last_relevant.? < last_zero) t.last_relevant = last_zero;
        }
    }
    if (!t.sign_wrote and t.out_pre_spaces == 0) t.num_count += 1;
    for (nodes) |n| {
        if (n.kind != .action) {
            try t.out.appendSlice(a, n.text);
            continue;
        }
        const id = n.key.?.id;
        switch (id) {
            .@"9", .@"0", .DEC, .D => try t.numpart(id),
            .COMMA => {
                if (!t.num_in) {
                    if (t.num.has(F_FILLMODE)) continue;
                    try t.put(' ');
                } else try t.put(',');
            },
            .G => {
                if (!t.num_in) {
                    if (t.num.has(F_FILLMODE)) continue;
                    try t.put(' ');
                } else try t.put(',');
            },
            .RN, .rn => {
                const s = if (id == .rn) try lowerAscii(a, t.number[t.number_p..]) else t.number[t.number_p..];
                if (t.num.has(F_FILLMODE)) {
                    try t.out.appendSlice(a, s);
                } else {
                    if (s.len < 15) try t.out.appendNTimes(a, ' ', 15 - s.len);
                    try t.out.appendSlice(a, s);
                }
            },
            .th, .TH => {
                if (t.num.has(F_ROMAN) or t.nat(0) == '#' or t.sign == '-' or t.num.has(F_DECIMAL)) continue;
                try t.out.appendSlice(a, try getTh(t.number, id == .TH));
            },
            .MI => {
                if (t.sign == '-') {
                    try t.put('-');
                } else if (t.num.has(F_FILLMODE)) continue else try t.put(' ');
            },
            .PL => {
                if (t.sign == '+') {
                    try t.put('+');
                } else if (t.num.has(F_FILLMODE)) continue else try t.put(' ');
            },
            .SG => try t.put(t.sign),
            .L => unreachable,
            else => continue,
        }
    }
    // the server builds a C string: a NUL written for a missing digit or sign ends the result
    return if (std.mem.findScalar(u8, t.out.items, 0)) |z| t.out.items[0..z] else t.out.items;
}

const NumTemplate = struct { nodes: []const FNode(NKey), num: Num };

/// A number template; a currency symbol (`L`) is the locale's, which is refused.
fn parseNum(a: Allocator, fmt: []const u8) Error!NumTemplate {
    var num: Num = .{};
    const nodes = try parseFormat(false, a, fmt, &num);
    if (num.currency) return error.Unsupported;
    return .{ .nodes = nodes, .num = num };
}

fn fillStr(a: Allocator, c: u8, n: usize) Error![]u8 {
    const s = try a.alloc(u8, n);
    @memset(s, c);
    return s;
}

/// The part of `s` before the point.
fn preLen(s: []const u8) usize {
    return std.mem.findScalar(u8, s, '.') orelse s.len;
}

/// `%+.*e` of an integer (through a double, as the server): the digits half to even.
fn expInt(a: Allocator, v: i64, post: i32) Error![]const u8 {
    const d: f64 = @floatFromInt(v);
    const exact: i128 = @intFromFloat(@abs(d));
    var buf: [48]u8 = undefined;
    var l: usize = 0;
    var m: u128 = @intCast(exact);
    if (m == 0) {
        buf[buf.len - 1] = '0';
        l = 1;
    }
    while (m > 0) : (m /= 10) {
        buf[buf.len - 1 - l] = @intCast('0' + m % 10);
        l += 1;
    }
    var digits: []u8 = try a.dupe(u8, buf[buf.len - l ..]);
    var exp10: i32 = @intCast(digits.len - 1);
    if (exact == 0) exp10 = 0;
    const want: usize = @as(usize, @intCast(post)) + 1;
    if (digits.len > want) {
        const rest = digits[want..];
        const first = rest[0];
        var any_more = false;
        for (rest[1..]) |c| if (c != '0') {
            any_more = true;
        };
        const last_odd = (digits[want - 1] - '0') % 2 == 1;
        const up = first > '5' or (first == '5' and (any_more or last_odd));
        digits = digits[0..want];
        if (up) {
            var i: usize = want;
            while (i > 0) {
                i -= 1;
                if (digits[i] == '9') {
                    digits[i] = '0';
                } else {
                    digits[i] += 1;
                    break;
                }
            } else {
                // 9.99 became 10.0
                digits = try std.mem.concat(a, u8, &.{ "1", digits[0 .. want - 1] });
                exp10 += 1;
            }
        }
    }
    var out: List = .empty;
    try out.append(a, if (d < 0) '-' else ' ');
    try out.append(a, digits[0]);
    if (post > 0) {
        try out.append(a, '.');
        try out.appendSlice(a, digits[1..]);
        if (digits.len < want) try out.appendNTimes(a, '0', want - digits.len);
    }
    try out.append(a, 'e');
    try out.append(a, if (exp10 < 0) '-' else '+');
    try putPadded(&out, a, @abs(exp10), 2);
    return out.items;
}

/// `to_char(integer or bigint, text)`.
pub fn intToChar(a: Allocator, value0: i64, is_int8: bool, fmt: []const u8) Error![]const u8 {
    if (fmt.len == 0) return "";
    const tpl = try parseNum(a, fmt);
    var num = tpl.num;
    var value = value0;
    var numstr: []const u8 = undefined;
    var out_pre_spaces: i32 = 0;
    var sign: u8 = 0;
    if (num.has(F_ROMAN)) {
        if (!is_int8 or std.math.cast(i32, value) != null) {
            numstr = try intToRoman(a, value);
        } else return error.OutOfRange;
    } else if (num.has(F_EEEE)) {
        // bigint goes through numeric_out_sci (no precision lost); integer through a double
        if (is_int8) return numericToChar(a, BigDecimal.fromInt(a, value) catch return error.OutOfMemory, fmt);
        numstr = try expInt(a, value, num.post);
    } else {
        if (num.has(F_MULTI)) {
            // the server multiplies by 10^multi converted to the type
            const m: f64 = std.math.pow(f64, 10, @floatFromInt(num.multi));
            if (is_int8) {
                if (!(m >= -9223372036854775808.0 and m < 9223372036854775808.0)) return error.OutOfRange;
                value = std.math.mul(i64, value, @as(i64, @intFromFloat(@round(m)))) catch return error.OutOfRange;
            } else {
                if (!(m >= -2147483648.0 and m < 2147483648.0)) return error.OutOfRange;
                const x = std.math.mul(i32, @intCast(value), @as(i32, @intFromFloat(@round(m)))) catch return error.OutOfRange;
                value = x;
            }
            num.pre += num.multi;
        }
        var buf: [24]u8 = undefined;
        var n: usize = 0;
        var mag: u64 = @abs(value);
        while (true) {
            buf[buf.len - 1 - n] = @intCast('0' + mag % 10);
            n += 1;
            mag /= 10;
            if (mag == 0) break;
        }
        const digits = buf[buf.len - n ..];
        sign = if (value < 0) '-' else '+';
        const pre_len: i32 = @intCast(n);
        if (num.post != 0) {
            const s = try a.alloc(u8, n + 1 + @as(usize, @intCast(num.post)));
            @memcpy(s[0..n], digits);
            s[n] = '.';
            @memset(s[n + 1 ..], '0');
            numstr = s;
        } else numstr = try a.dupe(u8, digits);
        if (pre_len < num.pre) {
            out_pre_spaces = num.pre - pre_len;
        } else if (pre_len > num.pre) {
            const s = try fillStr(a, '#', @intCast(num.pre + num.post + 1));
            s[@intCast(num.pre)] = '.';
            numstr = s;
        }
    }
    return numProcessToChar(a, tpl.nodes, num, numstr, out_pre_spaces, sign);
}

fn decErr(e: anyerror) Error {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.OutOfRange,
    };
}

/// `to_char(numeric, text)`.
pub fn numericToChar(a: Allocator, value: BigDecimal, fmt: []const u8) Error![]const u8 {
    if (fmt.len == 0) return "";
    const tpl = try parseNum(a, fmt);
    var num = tpl.num;
    var numstr: []const u8 = undefined;
    var out_pre_spaces: i32 = 0;
    var sign: u8 = 0;
    if (num.has(F_ROMAN)) {
        const x = BigDecimal.rescale(a, value, 0, .half_up) catch |e| return decErr(e);
        const n = x.coeff.toInt(i64) catch return error.OutOfRange;
        if (x.exponent != 0 and !x.isZero()) return error.OutOfRange;
        if (std.math.cast(i32, n) == null) return error.OutOfRange;
        numstr = try intToRoman(a, n);
    } else if (num.has(F_EEEE)) {
        var sig: []const u8 = undefined;
        var exp10: i64 = 0;
        if (value.isZero()) {
            sig = BigDecimal.toStringFixed(value, a, num.post, .half_up) catch |e| return decErr(e);
        } else {
            exp10 = value.adjusted(a) catch return error.OutOfMemory;
            const shifted = BigDecimal.scaleByPowerOfTen(value, std.math.cast(i32, -exp10) orelse return error.OutOfRange) catch |e| return decErr(e);
            sig = shifted.toStringFixed(a, num.post, .half_up) catch |e| return decErr(e);
        }
        var o: List = .empty;
        if (sig[0] != '-') try o.append(a, ' ');
        try o.appendSlice(a, sig);
        try o.append(a, 'e');
        try o.append(a, if (exp10 < 0) '-' else '+');
        try putPadded(&o, a, @intCast(@abs(exp10)), 2);
        numstr = o.items;
    } else {
        var val = value;
        if (num.has(F_MULTI)) {
            val = BigDecimal.scaleByPowerOfTen(value, num.multi) catch |e| return decErr(e);
            num.pre += num.multi;
        }
        const org = val.toStringFixed(a, num.post, .half_up) catch |e| return decErr(e);
        var body: []const u8 = org;
        if (org[0] == '-') {
            sign = '-';
            body = org[1..];
        } else sign = '+';
        numstr = body;
        const pre_len: i32 = @intCast(preLen(body));
        if (pre_len < num.pre) {
            out_pre_spaces = num.pre - pre_len;
        } else if (pre_len > num.pre) {
            const s = try fillStr(a, '#', @intCast(num.pre + num.post + 1));
            s[@intCast(num.pre)] = '.';
            numstr = s;
        }
    }
    return numProcessToChar(a, tpl.nodes, num, numstr, out_pre_spaces, sign);
}

// ---- numbers: to_number -------------------------------------------------------

/// The state of `NUM_processor` for to_number.
const ToNumber = struct {
    a: Allocator,
    num: *Num,
    in: []const u8,
    number: List = .empty,
    inout_p: usize = 0,
    read_dec: bool = false,
    read_post: i32 = 0,
    read_pre: i32 = 0,

    fn at(t: ToNumber, i: usize) u8 {
        return if (i < t.in.len) t.in[i] else 0;
    }

    fn overload(t: ToNumber) bool {
        return t.inout_p >= t.in.len;
    }

    fn amount(t: ToNumber, s: usize) bool {
        return t.inout_p + s <= t.in.len;
    }

    fn sign(t: *ToNumber) u8 {
        return t.number.items[0];
    }

    fn eatNonData(t: *ToNumber, n0: usize) void {
        var n = n0;
        while (n > 0) : (n -= 1) {
            if (t.overload()) break;
            if (std.mem.findScalar(u8, "0123456789.,+-", t.in[t.inout_p]) != null) break;
            t.inout_p += mblen(t.in[t.inout_p..]);
        }
    }

    fn numpart(t: *ToNumber, id: N) Error!void {
        var isread = false;
        if (t.overload()) return;
        if (t.at(t.inout_p) == ' ') t.inout_p += 1;
        if (t.overload()) return;
        // the sign before the number
        if (t.sign() == ' ' and (id == .@"0" or id == .@"9") and t.read_pre + t.read_post == 0) {
            if (t.num.has(F_LSIGN) and t.num.lsign == LSIGN_PRE) {
                if (t.amount(1) and t.at(t.inout_p) == '-') {
                    t.inout_p += 1;
                    t.number.items[0] = '-';
                } else if (t.amount(1) and t.at(t.inout_p) == '+') {
                    t.inout_p += 1;
                    t.number.items[0] = '+';
                }
            } else {
                const c = t.at(t.inout_p);
                if (c == '-' or (t.num.has(F_BRACKET) and c == '<')) {
                    t.number.items[0] = '-';
                    t.inout_p += 1;
                } else if (c == '+') {
                    t.number.items[0] = '+';
                    t.inout_p += 1;
                }
            }
        }
        if (t.overload()) return;
        // a digit or the decimal point
        if (std.ascii.isDigit(t.at(t.inout_p))) {
            if (t.read_dec and t.read_post == t.num.post) return;
            try t.number.append(t.a, t.at(t.inout_p));
            if (t.read_dec) t.read_post += 1 else t.read_pre += 1;
            isread = true;
        } else if (t.num.has(F_DECIMAL) and !t.read_dec) {
            if (t.amount(1) and t.at(t.inout_p) == '.') {
                try t.number.append(t.a, '.');
                t.read_dec = true;
                isread = true;
            }
        }
        if (t.overload()) return;
        // the sign behind the last number
        if (t.sign() == ' ' and t.read_pre + t.read_post > 0) {
            if (t.num.has(F_LSIGN) and isread and t.inout_p + 1 < t.in.len and !std.ascii.isDigit(t.at(t.inout_p + 1))) {
                const tmp = t.inout_p;
                t.inout_p += 1;
                if (t.amount(1) and t.at(t.inout_p) == '-') {
                    t.number.items[0] = '-';
                } else if (t.amount(1) and t.at(t.inout_p) == '+') {
                    t.number.items[0] = '+';
                }
                if (t.sign() == ' ') t.inout_p = tmp;
            } else if (!isread and !t.num.has(F_LSIGN) and (t.num.has(F_PLUS) or t.num.has(F_MINUS))) {
                const c = t.at(t.inout_p);
                if (c == '-' or c == '+') t.number.items[0] = c;
            }
        }
    }
};

/// `to_number(text, text)`. An empty template is NULL.
pub fn toNumber(a: Allocator, text: []const u8, fmt: []const u8) Error!?BigDecimal {
    if (fmt.len == 0) return null;
    const tpl = try parseNum(a, fmt);
    var num = tpl.num;
    if (num.has(F_EEEE) or num.has(F_ROMAN)) return error.Unsupported;
    var t: ToNumber = .{ .a = a, .num = &num, .in = text };
    try t.number.append(a, ' ');
    for (tpl.nodes) |n| {
        if (t.overload()) break;
        if (n.kind != .action) {
            t.inout_p += mblen(text[t.inout_p..]);
            continue;
        }
        const id = n.key.?.id;
        switch (id) {
            .@"9", .@"0", .DEC, .D => try t.numpart(id),
            .COMMA => {
                if (num.has(F_FILLMODE)) continue;
                if (t.at(t.inout_p) != ',') continue;
            },
            .G => {
                if (num.has(F_FILLMODE)) continue;
                if (t.amount(1) and t.at(t.inout_p) == ',') {} else continue;
            },
            .th, .TH => {
                // the sign is never '-' here, and the digits are the number's
                if (num.has(F_DECIMAL)) continue;
                t.eatNonData(2);
                continue;
            },
            .MI => {
                if (t.at(t.inout_p) == '-') {
                    t.number.items[0] = '-';
                } else {
                    t.eatNonData(1);
                    continue;
                }
            },
            .PL => {
                if (t.at(t.inout_p) == '+') {
                    t.number.items[0] = '+';
                } else {
                    t.eatNonData(1);
                    continue;
                }
            },
            .SG => {
                const c = t.at(t.inout_p);
                if (c == '-' or c == '+') {
                    t.number.items[0] = c;
                } else {
                    t.eatNonData(1);
                    continue;
                }
            },
            else => continue,
        }
        t.inout_p += 1;
    }
    if (t.number.items[t.number.items.len - 1] == '.') _ = t.number.pop();
    const read_post = t.read_post;
    const scale = read_post;
    const precision = num.pre + num.multi + scale;
    // numeric_in of the text
    var s: []const u8 = std.mem.trim(u8, t.number.items, " ");
    var neg = false;
    if (s.len > 0 and (s[0] == '-' or s[0] == '+')) {
        neg = s[0] == '-';
        s = s[1..];
    }
    var digits: usize = 0;
    var dots: usize = 0;
    for (s) |c| {
        if (std.ascii.isDigit(c)) digits += 1 else if (c == '.') dots += 1 else return error.InvalidText;
    }
    if (digits == 0 or dots > 1) return error.InvalidText;
    if (scale > 1000) return error.Unsupported;
    // apply_typmod: the digits before the point must fit what the pattern gave
    const int_part = s[0..preLen(s)];
    const significant = std.mem.trimStart(u8, int_part, "0");
    if (@as(i64, @intCast(significant.len)) > @as(i64, precision) - scale) return error.OutOfRange;
    var d = BigDecimal.parse(a, s) catch |e| return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.Overflow => error.OutOfRange,
        error.InvalidCharacter => error.InvalidText,
    };
    if (neg and !d.isZero()) d.negate();
    if (num.has(F_MULTI)) {
        // numeric_mul by numeric_power(10, -multi), which has 16 + multi places
        const places: i32 = @intCast(@min(@as(i64, scale) + 16 + num.multi, 1000));
        d = BigDecimal.scaleByPowerOfTen(d, -num.multi) catch |e| return decErr(e);
        d = BigDecimal.rescale(a, d, -places, .half_up) catch |e| return decErr(e);
    }
    return d;
}
