// SPDX-License-Identifier: MIT

//! SPAYD, the Short Payment Descriptor: the text in the payment QR codes of
//! Czech and Slovak invoices ("QR Platba"), written and read.
//!
//!     SPD*1.0*ACC:CZ9106000000000000000123*AM:450.00*CC:CZK*MSG:PLATBA ZA ZBOZI*X-VS:1234567890
//!
//! `write` refuses a payment a bank would misread; `parse` reads a descriptor
//! back. Account numbers in the domestic form ("19-2000145399/0800") become
//! IBANs with `domesticIban`, their check digits verified.

const std = @import("std");
const Writer = std.Io.Writer;

pub const meta = .{
    .doc = "SPAYD (Short Payment Descriptor, the Czech/Slovak \"QR Platba\" text): write with every field checked (IBAN mod 97, symbols, lengths, amount), parse with percent-decoding and checksum, and Czech/Slovak domestic account numbers (mod 11) to IBAN",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "the SPAYD 1.0 format description (qr-platba.cz)",
    .deps = .{},
};

pub const Error = error{
    /// Not an IBAN: its length, characters or check digits are wrong.
    BadIban,
    /// Not a bank code of 8 or 11 characters.
    BadBic,
    /// More than 9 999 999.99.
    AmountTooLarge,
    /// Not three capital letters.
    BadCurrency,
    /// No such day.
    BadDate,
    /// A symbol or reference that is not digits, or too many of them.
    BadNumber,
    /// More characters than the format allows, or a descriptor longer than
    /// `max_text`.
    TooLong,
    /// Text that is not UTF-8.
    InvalidUtf8,
};

pub const Account = struct {
    iban: []const u8,
    /// The bank's SWIFT code; empty when not given.
    bic: []const u8 = "",
};

pub const Date = struct { year: u16, month: u8, day: u8 };

/// Where the payee wants to hear of the payment.
pub const Notify = union(enum) { phone: []const u8, email: []const u8 };

/// Empty strings and nulls are left out.
pub const Payment = struct {
    account: Account,
    /// Accounts the payer may choose instead.
    alternates: [2]?Account = .{ null, null },
    /// In hundredths of the currency: 45000 is 450.00.
    amount: ?u64 = null,
    currency: []const u8 = "",
    due: ?Date = null,
    /// For the payee, at most 60 characters.
    message: []const u8 = "",
    /// The payee's name, at most 35 characters.
    recipient: []const u8 = "",
    /// The payee's number of the payment, at most 16 digits.
    reference: []const u8 = "",
    /// Asks for an instant payment.
    instant: bool = false,
    notify: ?Notify = null,
    variable_symbol: []const u8 = "",
    specific_symbol: []const u8 = "",
    constant_symbol: []const u8 = "",
    /// Days to try again when the payment fails, 0 to 30.
    retry_days: ?u8 = null,
    /// The payer's own mark, at most 20 characters.
    payer_id: []const u8 = "",
    url: []const u8 = "",
};

/// 9 999 999.99, the most its ten characters hold.
pub const max_amount = 999_999_999;

const max_message = 60;
const max_recipient = 35;
const max_payer_id = 20;
const max_url = 140;
const max_address = 320;

/// Writes the descriptor, without a checksum (it is optional, and the format
/// leaves open which bytes it covers; see the SPEC).
pub fn write(w: *Writer, p: *const Payment) (Error || Writer.Error)!void {
    try check(p);
    try w.writeAll("SPD*1.0*ACC:");
    try writeAccount(w, p.account);
    var first = true;
    for (p.alternates) |alt| if (alt) |a| {
        try w.writeAll(if (first) "*ALT-ACC:" else ",");
        first = false;
        try writeAccount(w, a);
    };
    if (p.amount) |a| try w.print("*AM:{d}.{d:0>2}", .{ a / 100, a % 100 });
    if (p.currency.len > 0) try w.print("*CC:{s}", .{p.currency});
    if (p.due) |d| try w.print("*DT:{d:0>4}{d:0>2}{d:0>2}", .{ d.year, d.month, d.day });
    try writeText(w, "MSG", p.message);
    try writeText(w, "RN", p.recipient);
    try writeText(w, "RF", p.reference);
    if (p.instant) try w.writeAll("*PT:IP");
    if (p.notify) |n| switch (n) {
        .phone => |v| try w.print("*NT:P*NTA:{s}", .{v}), // checked: digits and a plus
        .email => |v| {
            try w.writeAll("*NT:E");
            try writeText(w, "NTA", v);
        },
    };
    if (p.retry_days) |n| try w.print("*X-PER:{d}", .{n});
    try writeText(w, "X-VS", p.variable_symbol);
    try writeText(w, "X-SS", p.specific_symbol);
    try writeText(w, "X-KS", p.constant_symbol);
    try writeText(w, "X-ID", p.payer_id);
    try writeText(w, "X-URL", p.url);
}

/// Whether `write` takes the payment.
pub fn check(p: *const Payment) Error!void {
    try checkAccount(p.account);
    for (p.alternates) |alt| if (alt) |a| try checkAccount(a);
    if (p.amount) |a| if (a > max_amount) return error.AmountTooLarge;
    if (p.currency.len > 0) {
        if (p.currency.len != 3) return error.BadCurrency;
        for (p.currency) |c| if (!std.ascii.isUpper(c)) return error.BadCurrency;
    }
    if (p.due) |d| try checkDate(d);
    try checkLength(p.message, max_message);
    try checkLength(p.recipient, max_recipient);
    try checkLength(p.payer_id, max_payer_id);
    try checkLength(p.url, max_url);
    try checkDigits(p.reference, 16);
    try checkDigits(p.variable_symbol, 10);
    try checkDigits(p.specific_symbol, 10);
    try checkDigits(p.constant_symbol, 10);
    if (p.retry_days) |n| if (n > 30) return error.BadNumber;
    if (p.notify) |n| switch (n) {
        .phone => |v| {
            const digits = if (std.mem.startsWith(u8, v, "+")) v[1..] else v;
            if (digits.len == 0) return error.BadNumber;
            try checkDigits(digits, 14);
        },
        .email => |v| try checkLength(v, max_address),
    };
}

fn checkAccount(a: Account) Error!void {
    if (!validIban(a.iban)) return error.BadIban;
    if (a.bic.len == 0) return;
    if (a.bic.len != 8 and a.bic.len != 11) return error.BadBic;
    for (a.bic, 0..) |c, i| switch (c) {
        'A'...'Z' => {},
        '0'...'9' => if (i < 6) return error.BadBic, // the bank and the country
        else => return error.BadBic,
    };
}

fn checkDate(d: Date) error{BadDate}!void {
    if (d.year == 0 or d.year > 9999 or d.month == 0 or d.month > 12 or d.day == 0) return error.BadDate;
    const leap = d.year % 4 == 0 and (d.year % 100 != 0 or d.year % 400 == 0);
    const days: u8 = switch (d.month) {
        2 => if (leap) 29 else 28,
        4, 6, 9, 11 => 30,
        else => 31,
    };
    if (d.day > days) return error.BadDate;
}

fn checkLength(s: []const u8, max: usize) error{ TooLong, InvalidUtf8 }!void {
    const n = std.unicode.utf8CountCodepoints(s) catch return error.InvalidUtf8;
    if (n > max) return error.TooLong;
}

fn checkDigits(s: []const u8, max: usize) error{BadNumber}!void {
    if (s.len > max) return error.BadNumber;
    for (s) |c| if (!std.ascii.isDigit(c)) return error.BadNumber;
}

fn writeAccount(w: *Writer, a: Account) Writer.Error!void {
    try w.writeAll(a.iban);
    if (a.bic.len > 0) try w.print("+{s}", .{a.bic});
}

/// Nothing for an empty value. Around a value no white space may stand.
fn writeText(w: *Writer, key: []const u8, value: []const u8) Writer.Error!void {
    const v = std.mem.trim(u8, value, " \t\r\n");
    if (v.len == 0) return;
    try w.print("*{s}:", .{key});
    for (v) |c| switch (c) {
        // the star ends a value, the percent sign starts a code; a plus is a
        // space to some readers of such codes
        '*', '%', '+' => try w.print("%{X:0>2}", .{c}),
        ' '...'$', '&'...')', ','...'~' => try w.writeByte(c),
        else => try w.print("%{X:0>2}", .{c}),
    };
}

// ── accounts ────────────────────────────────────────────────────────────────

/// An IBAN as it goes into the descriptor: capitals and digits without
/// spaces, the right check digits, the right length for CZ and SK.
pub fn validIban(s: []const u8) bool {
    if (s.len < 15 or s.len > 34) return false;
    for (s, 0..) |c, i| switch (c) {
        'A'...'Z' => if (i == 2 or i == 3) return false,
        '0'...'9' => if (i < 2) return false,
        else => return false,
    };
    const domestic = std.mem.eql(u8, s[0..2], "CZ") or std.mem.eql(u8, s[0..2], "SK");
    if (domestic) {
        if (s.len != 24) return false;
        for (s[4..]) |c| if (!std.ascii.isDigit(c)) return false;
    }
    return mod97(s) == 1;
}

/// The remainder of the number an IBAN stands for: its first four characters
/// moved to the end, letters counted from A = 10.
fn mod97(s: []const u8) u32 {
    var r: u32 = 0;
    for (0..s.len) |i| {
        const c = s[(i + 4) % s.len];
        r = if (c <= '9') (r * 10 + c - '0') % 97 else (r * 100 + c - 'A' + 10) % 97;
    }
    return r;
}

pub const Country = enum { cz, sk };

/// "19-2000145399/0800" as an IBAN. The prefix and its dash may be missing;
/// both numbers must pass the banks' mod 11 check.
pub fn domesticIban(out: *[24]u8, country: Country, account: []const u8) error{BadAccount}![]const u8 {
    const slash = std.mem.findScalar(u8, account, '/') orelse return error.BadAccount;
    const bank = account[slash + 1 ..];
    const dash = std.mem.findScalar(u8, account[0..slash], '-');
    const prefix = if (dash) |d| account[0..d] else "";
    const number = account[if (dash) |d| d + 1 else 0..slash];
    if (bank.len != 4 or number.len < 2 or number.len > 10 or prefix.len > 6) return error.BadAccount;
    if (dash != null and prefix.len == 0) return error.BadAccount;

    out[0..4].* = switch (country) {
        .cz => "CZ00".*,
        .sk => "SK00".*,
    };
    @memset(out[4..], '0');
    out[4..8].* = bank[0..4].*;
    @memcpy(out[14 - prefix.len .. 14], prefix);
    @memcpy(out[24 - number.len ..], number);
    for (out[4..]) |c| if (!std.ascii.isDigit(c)) return error.BadAccount;
    if (weighted(out[8..14]) % 11 != 0 or weighted(out[14..24]) % 11 != 0) return error.BadAccount;
    if (std.mem.allEqual(u8, out[14..24], '0')) return error.BadAccount;
    const digits = 98 - mod97(out);
    out[2] = '0' + @as(u8, @intCast(digits / 10));
    out[3] = '0' + @as(u8, @intCast(digits % 10));
    return out;
}

fn weighted(digits: []const u8) u32 {
    const weights = [_]u8{ 6, 3, 7, 9, 10, 5, 8, 4, 2, 1 };
    var sum: u32 = 0;
    for (digits, weights[weights.len - digits.len ..]) |c, k| sum += @as(u32, c - '0') * k;
    return sum;
}

// ── reading ─────────────────────────────────────────────────────────────────

pub const ParseError = Error || error{
    /// Not a payment descriptor of version 1.
    NotSpayd,
    /// An attribute without a key or a colon, a broken percent code, a value
    /// its key does not allow.
    Malformed,
    /// A key stands there twice, or the account is missing.
    BadAttributes,
    /// The descriptor has a checksum and it is another one.
    ChecksumMismatch,
    /// `buf` is shorter than the text.
    NoSpaceLeft,
};

/// The longest descriptor `parse` reads: what the largest QR code holds of
/// capitals and digits.
pub const max_text = 4296;

/// Reads a descriptor. Strings of the result stand in `buf`, which must be at
/// least as long as `text`. Keys this module does not know are passed over;
/// a longer text than the format allows is cut, as the format says.
pub fn parse(text: []const u8, buf: []u8) ParseError!Payment {
    if (!std.mem.startsWith(u8, text, "SPD*1.")) return error.NotSpayd;
    if (text.len > max_text) return error.TooLong; // `checksumHolds` is quadratic
    const version_end = std.mem.findScalarPos(u8, text, 6, '*') orelse return error.NotSpayd;
    if (version_end == 6) return error.NotSpayd;
    for (text[6..version_end]) |c| if (!std.ascii.isDigit(c)) return error.NotSpayd;
    if (buf.len < text.len) return error.NoSpaceLeft;

    const Key = enum { ACC, @"ALT-ACC", AM, CC, DT, MSG, RN, RF, PT, NT, NTA, CRC32, @"X-PER", @"X-VS", @"X-SS", @"X-KS", @"X-ID", @"X-URL" };
    var seen: std.EnumSet(Key) = .empty;
    var p: Payment = .{ .account = .{ .iban = "" } };
    var channel: ?u8 = null;
    var address: []const u8 = "";
    var used: usize = 0;
    var it = std.mem.splitScalar(u8, text[version_end + 1 ..], '*');
    while (it.next()) |attribute| {
        if (attribute.len == 0) {
            if (it.peek() == null) break; // the star behind the last value
            return error.Malformed;
        }
        const colon = std.mem.findScalar(u8, attribute, ':') orelse return error.Malformed;
        if (colon == 0) return error.Malformed;
        for (attribute[0..colon]) |c| switch (c) {
            'A'...'Z', '-' => {},
            '0'...'9' => {}, // CRC32
            else => return error.Malformed,
        };
        const key = std.meta.stringToEnum(Key, attribute[0..colon]) orelse continue;
        if (seen.contains(key)) return error.BadAttributes;
        seen.insert(key);
        const v = try decode(attribute[colon + 1 ..], buf[used..]);
        used += v.len;
        switch (key) {
            .ACC => p.account = splitAccount(v),
            .@"ALT-ACC" => {
                var list = std.mem.splitScalar(u8, v, ',');
                for (&p.alternates) |*alt| alt.* = splitAccount(std.mem.trim(u8, list.next() orelse break, " "));
                if (list.next() != null) return error.Malformed;
            },
            .AM => p.amount = try parseAmount(v),
            .CC => p.currency = v,
            .DT => {
                if (v.len != 8) return error.BadDate;
                checkDigits(v, 8) catch return error.BadDate;
                p.due = .{
                    .year = std.fmt.parseInt(u16, v[0..4], 10) catch unreachable,
                    .month = std.fmt.parseInt(u8, v[4..6], 10) catch unreachable,
                    .day = std.fmt.parseInt(u8, v[6..8], 10) catch unreachable,
                };
            },
            .MSG => p.message = cut(v, max_message),
            .RN => p.recipient = cut(v, max_recipient),
            .RF => p.reference = v,
            .PT => p.instant = std.mem.eql(u8, v, "IP"),
            .NT => channel = if (v.len == 1 and (v[0] == 'P' or v[0] == 'E')) v[0] else return error.Malformed,
            .NTA => address = v,
            .CRC32 => if (!try checksumHolds(text, version_end + 1, v)) return error.ChecksumMismatch,
            .@"X-PER" => p.retry_days = std.fmt.parseInt(u8, v, 10) catch return error.BadNumber,
            .@"X-VS" => p.variable_symbol = v,
            .@"X-SS" => p.specific_symbol = v,
            .@"X-KS" => p.constant_symbol = v,
            .@"X-ID" => p.payer_id = cut(v, max_payer_id),
            .@"X-URL" => p.url = cut(v, max_url),
        }
    }
    if (!seen.contains(.ACC)) return error.BadAttributes;
    if (channel) |c| if (address.len > 0) {
        p.notify = if (c == 'P') .{ .phone = address } else .{ .email = address };
    };
    try check(&p);
    return p;
}

fn splitAccount(v: []const u8) Account {
    const plus = std.mem.findScalar(u8, v, '+') orelse return .{ .iban = v };
    return .{ .iban = v[0..plus], .bic = v[plus + 1 ..] };
}

fn parseAmount(v: []const u8) ParseError!u64 {
    const dot = std.mem.findScalar(u8, v, '.') orelse v.len;
    const decimals = if (dot < v.len) v[dot + 1 ..] else "";
    if (dot == 0 or decimals.len > 2) return error.Malformed;
    checkDigits(v[0..dot], v.len) catch return error.Malformed;
    checkDigits(decimals, 2) catch return error.Malformed;
    const whole = std.fmt.parseInt(u64, v[0..dot], 10) catch return error.AmountTooLarge;
    var cents: u64 = 0;
    for (0..2) |i| cents = cents * 10 + if (i < decimals.len) decimals[i] - '0' else 0;
    if (whole > max_amount / 100) return error.AmountTooLarge;
    return whole * 100 + cents;
}

fn cut(v: []const u8, max: usize) []const u8 {
    var it: std.unicode.Utf8Iterator = .{ .bytes = v, .i = 0 };
    for (0..max) |_| if (it.nextCodepoint() == null) break;
    return v[0..it.i];
}

fn decode(s: []const u8, buf: []u8) error{ Malformed, InvalidUtf8 }![]const u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) : (n += 1) {
        if (s[i] != '%') {
            buf[n] = s[i];
            i += 1;
            continue;
        }
        if (s.len - i < 3) return error.Malformed;
        const hi = std.fmt.charToDigit(s[i + 1], 16) catch return error.Malformed;
        const lo = std.fmt.charToDigit(s[i + 2], 16) catch return error.Malformed;
        buf[n] = hi * 16 + lo;
        i += 3;
    }
    if (!std.unicode.utf8ValidateSlice(buf[0..n])) return error.InvalidUtf8;
    return buf[0..n];
}

/// Programs differ in what they sum: the attributes sorted, as the format
/// says, or as they stand, with or without the star behind the last one.
fn checksumHolds(text: []const u8, start: usize, value: []const u8) error{Malformed}!bool {
    if (value.len == 0 or value.len > 8) return error.Malformed;
    const want = std.fmt.parseInt(u32, value, 16) catch return error.Malformed;
    for ([_]bool{ true, false }) |sorted| {
        var sum: std.hash.Crc32 = .init();
        sum.update(text[0..start]);
        var last: ?[]const u8 = null;
        var bare: u32 = sum.final();
        var pos: usize = start;
        while (true) {
            const next = if (sorted) nextSorted(text[start..], last) else nextInPlace(text, &pos);
            const a = next orelse break;
            sum.update(a);
            bare = sum.final(); // without the star
            sum.update("*");
            last = a;
        }
        if (bare == want or sum.final() == want) return true;
    }
    return false;
}

const sum_key = "CRC32:";

fn nextInPlace(text: []const u8, pos: *usize) ?[]const u8 {
    while (pos.* < text.len) {
        const a = std.mem.sliceTo(text[pos.*..], '*');
        pos.* += a.len + 1;
        if (a.len > 0 and !std.mem.startsWith(u8, a, sum_key)) return a;
    }
    return null;
}

/// The smallest attribute greater than `last`, by key, then value, then place
/// (a key we do not know may stand there twice).
fn nextSorted(attributes: []const u8, last: ?[]const u8) ?[]const u8 {
    var best: ?[]const u8 = null;
    var pos: usize = 0;
    while (nextInPlace(attributes, &pos)) |a| {
        if (last) |l| if (order(a, l) != .gt) continue;
        if (best) |b| if (order(a, b) != .lt) continue;
        best = a;
    }
    return best;
}

fn order(a: []const u8, b: []const u8) std.math.Order {
    const key = std.mem.order(u8, std.mem.sliceTo(a, ':'), std.mem.sliceTo(b, ':'));
    if (key != .eq) return key;
    const whole = std.mem.order(u8, a, b);
    return if (whole != .eq) whole else std.math.order(@intFromPtr(a.ptr), @intFromPtr(b.ptr));
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test {
    _ = @import("fuzz_test.zig");
}

fn expectWritten(want: []const u8, p: Payment) !void {
    var buf: [2048]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try write(&w, &p);
    try testing.expectEqualStrings(want, w.buffered());
}

const example = "SPD*1.0*ACC:CZ9106000000000000000123*AM:450.00*CC:CZK*MSG:PLATBA ZA ZBOZI*X-VS:1234567890";
const base: Payment = .{ .account = .{ .iban = "CZ9106000000000000000123" } };

test "the format's own example, written and read" {
    const p: Payment = .{
        .account = .{ .iban = "CZ9106000000000000000123" },
        .amount = 45000,
        .currency = "CZK",
        .message = "PLATBA ZA ZBOZI",
        .variable_symbol = "1234567890",
    };
    try expectWritten(example, p);
    var buf: [example.len]u8 = undefined;
    try testing.expectEqualDeep(p, try parse(example, &buf));
}

test "every field" {
    const text = "SPD*1.0*ACC:CZ5855000000001265098001+RZBCCZPP*ALT-ACC:CZ9106000000000000000123,SK3112000000198742637541+TATRSKBX" ++
        "*AM:0.05*CC:EUR*DT:20240229*MSG:P%C5%99i %2A 5%25 1%2B1*RN:PETR DVORAK*RF:1234567890123456*PT:IP*NT:E*NTA:a%2Bb@example.org" ++
        "*X-PER:7*X-VS:0001*X-SS:22*X-KS:0308*X-ID:ABC*X-URL:HTTPS://EXAMPLE.ORG/?a=1&b=2";
    const p: Payment = .{
        .account = .{ .iban = "CZ5855000000001265098001", .bic = "RZBCCZPP" },
        .alternates = .{ .{ .iban = "CZ9106000000000000000123" }, .{ .iban = "SK3112000000198742637541", .bic = "TATRSKBX" } },
        .amount = 5,
        .currency = "EUR",
        .due = .{ .year = 2024, .month = 2, .day = 29 },
        .message = "Při * 5% 1+1",
        .recipient = "PETR DVORAK",
        .reference = "1234567890123456",
        .instant = true,
        .notify = .{ .email = "a+b@example.org" },
        .retry_days = 7,
        .variable_symbol = "0001",
        .specific_symbol = "22",
        .constant_symbol = "0308",
        .payer_id = "ABC",
        .url = "HTTPS://EXAMPLE.ORG/?a=1&b=2",
    };
    try expectWritten(text, p);
    var buf: [text.len]u8 = undefined;
    try testing.expectEqualDeep(p, try parse(text, &buf));
}

test "a phone, one alternative account, values without white space around" {
    var p = base;
    p.notify = .{ .phone = "+420123456789" };
    p.alternates[1] = .{ .iban = "CZ5855000000001265098001" };
    p.message = " a\n";
    p.recipient = "  ";
    try expectWritten("SPD*1.0*ACC:CZ9106000000000000000123*ALT-ACC:CZ5855000000001265098001*MSG:a*NT:P*NTA:+420123456789", p);
}

test "what write refuses" {
    const Case = struct { Error, Payment };
    var cases: [40]Case = undefined;
    var n: usize = 0;
    const add = struct {
        fn add(c: []Case, i: *usize, err: Error, comptime field: []const u8, v: @FieldType(Payment, field)) void {
            c[i.*] = .{ err, base };
            @field(c[i.*][1], field) = v;
            i.* += 1;
        }
    }.add;
    const ok = "CZ9106000000000000000123";
    add(&cases, &n, error.BadIban, "account", .{ .iban = "" });
    add(&cases, &n, error.BadIban, "account", .{ .iban = "CZ9106000000000000000124" });
    add(&cases, &n, error.BadIban, "alternates", .{ null, .{ .iban = "CZ91" } });
    add(&cases, &n, error.BadBic, "account", .{ .iban = ok, .bic = "RZBCCZP" });
    add(&cases, &n, error.BadBic, "account", .{ .iban = ok, .bic = "RZBCCZPPX" });
    add(&cases, &n, error.BadBic, "account", .{ .iban = ok, .bic = "RZBCC1PP" });
    add(&cases, &n, error.BadBic, "account", .{ .iban = ok, .bic = "RZBCCZpp" });
    add(&cases, &n, error.AmountTooLarge, "amount", max_amount + 1);
    add(&cases, &n, error.BadCurrency, "currency", "CZ");
    add(&cases, &n, error.BadCurrency, "currency", "czk");
    add(&cases, &n, error.BadDate, "due", .{ .year = 2023, .month = 2, .day = 29 });
    add(&cases, &n, error.BadDate, "due", .{ .year = 2100, .month = 2, .day = 29 });
    add(&cases, &n, error.BadDate, "due", .{ .year = 2023, .month = 4, .day = 31 });
    add(&cases, &n, error.BadDate, "due", .{ .year = 2023, .month = 13, .day = 1 });
    add(&cases, &n, error.BadDate, "due", .{ .year = 2023, .month = 0, .day = 1 });
    add(&cases, &n, error.BadDate, "due", .{ .year = 2023, .month = 1, .day = 0 });
    add(&cases, &n, error.BadDate, "due", .{ .year = 2023, .month = 1, .day = 32 });
    add(&cases, &n, error.BadDate, "due", .{ .year = 0, .month = 1, .day = 1 });
    add(&cases, &n, error.BadDate, "due", .{ .year = 10000, .month = 1, .day = 1 });
    add(&cases, &n, error.TooLong, "message", "č" ++ "x" ++ &@as([59]u8, @splat('y')));
    add(&cases, &n, error.TooLong, "recipient", &@as([36]u8, @splat('y')));
    add(&cases, &n, error.TooLong, "payer_id", &@as([21]u8, @splat('y')));
    add(&cases, &n, error.TooLong, "url", &@as([141]u8, @splat('y')));
    add(&cases, &n, error.TooLong, "notify", .{ .email = &@as([321]u8, @splat('y')) });
    add(&cases, &n, error.InvalidUtf8, "message", "\xff");
    add(&cases, &n, error.BadNumber, "reference", "12345678901234567");
    add(&cases, &n, error.BadNumber, "variable_symbol", "12345678901");
    add(&cases, &n, error.BadNumber, "variable_symbol", "12a");
    add(&cases, &n, error.BadNumber, "specific_symbol", "-1");
    add(&cases, &n, error.BadNumber, "constant_symbol", "1 ");
    add(&cases, &n, error.BadNumber, "retry_days", 31);
    add(&cases, &n, error.BadNumber, "notify", .{ .phone = "+" });
    add(&cases, &n, error.BadNumber, "notify", .{ .phone = "12 34" });
    add(&cases, &n, error.BadNumber, "notify", .{ .phone = "123456789012345" });
    for (cases[0..n]) |c| {
        var buf: [2048]u8 = undefined;
        var w: Writer = .fixed(&buf);
        try testing.expectError(c[0], write(&w, &c[1]));
        try testing.expectEqual(0, w.buffered().len); // nothing half written
    }
}

test "the limits themselves are fine" {
    var p = base;
    p.amount = max_amount;
    p.message = "č" ++ &@as([59]u8, @splat('y'));
    p.recipient = &@as([35]u8, @splat('y'));
    p.payer_id = &@as([20]u8, @splat('y'));
    p.url = &@as([140]u8, @splat('y'));
    p.notify = .{ .email = &@as([320]u8, @splat('y')) };
    p.retry_days = 30;
    p.due = .{ .year = 2000, .month = 2, .day = 29 };
    try check(&p);
    p.account.bic = "RZBCCZ2P"; // digits only behind the bank and the country
    p.notify = .{ .phone = "00420123456789" };
    p.due = .{ .year = 9999, .month = 12, .day = 31 };
    try check(&p);
    try expectWritten("SPD*1.0*ACC:CZ9106000000000000000123*AM:9999999.99", .{ .account = base.account, .amount = max_amount });
}

test "IBANs" {
    // examples of the IBAN registry and of national banks' pages
    const good = [_][]const u8{
        "CZ6508000000192000145399", "SK3112000000198742637541",    "DE89370400440532013000",          "GB29NWBK60161331926819",
        "NO9386011117947",          "FR1420041010050500013M02606", "MT84MALT011000012345MTLCAST001S",
    };
    for (good) |s| try testing.expect(validIban(s));
    const bad = [_][]const u8{
        "CZ6508000000192000145398",                     "CZ65 0800 0000 1920 0014 5399", "cz6508000000192000145399",
        "6508000000192000145399CZ",                     "CZA508000000192000145399",      "C16508000000192000145399",
        "DE8937040044",                                 "",                              "CZ",
        "GB29NWBK60161331926819GB29NWBK60161331926819",
    };
    for (bad) |s| try testing.expect(!validIban(s));
    // 34 characters are the most; a letter is no check digit, whatever the sum says
    try testing.expect(validIban("GB61NWBK12345678901234567890123456"));
    for ([_][]const u8{ "GB65NWBK123456789012345678901234567", "DEA5000000000000000016", "DE5A000000000000000063" }) |s| {
        try testing.expectEqual(1, mod97(s));
        try testing.expect(!validIban(s));
    }
    // right check digits, the wrong length or a letter for the country
    try testing.expectEqual(1, mod97("CZ340800000019200014539"));
    try testing.expect(!validIban("CZ340800000019200014539"));
    try testing.expectEqual(1, mod97("CZ89080000001920001453AA"));
    try testing.expect(!validIban("CZ89080000001920001453AA"));
}

test "domestic account numbers" {
    var out: [24]u8 = undefined;
    const good = [_]struct { Country, []const u8, []const u8 }{
        .{ .cz, "19-2000145399/0800", "CZ6508000000192000145399" }, // the example of the IBAN registry
        .{ .sk, "19-8742637541/1200", "SK3112000000198742637541" }, // the same for Slovakia
        .{ .cz, "1265098001/5500", "CZ5855000000001265098001" }, // the format's own page
        .{ .cz, "000019-2000145399/0800", "CZ6508000000192000145399" },
        .{ .cz, "123/0600", "CZ9106000000000000000123" },
        .{ .cz, "19/0800", "CZ3308000000000000000019" }, // two digits, the fewest
    };
    for (good) |g| {
        const iban = try domesticIban(&out, g[0], g[1]);
        try testing.expectEqualStrings(g[2], iban);
        try testing.expect(validIban(iban));
    }
    const bad = [_][]const u8{
        "19-2000145398/0800",  "18-2000145399/0800", "2000145399",              "2000145399/080",      "2000145399/08000",
        "-2000145399/0800",    "19-/0800",           "5/0800",                  "00/0800",             "1234567-2000145399/0800",
        "12000145399/0800",    "20001x5399/0800",    "19-2000145399/08a0",      "19-2000145399/0800/", "",
        "19-20-2000145399/01",
        // a digit too many, a zero, would pass the sums
        "02000145399/0800",   "0000019-2000145399/0800",
    };
    for (bad) |s| try testing.expectError(error.BadAccount, domesticIban(&out, .cz, s));
}

test "what parse takes beyond its own writing" {
    var buf: [512]u8 = undefined;
    // a star at the end, keys of others, another order, a later 1.x
    const p = try parse("SPD*1.1*X-VS:5*X-SELF:abc*AM:7*ACC:CZ9106000000000000000123*MSG:a:b%c4%8d*PT:XYZ*", &buf);
    try testing.expectEqualStrings("5", p.variable_symbol);
    try testing.expectEqual(700, p.amount.?);
    try testing.expectEqualStrings("a:bč", p.message);
    try testing.expect(!p.instant);
    try testing.expectEqual(50, (try parse("SPD*1.0*ACC:CZ9106000000000000000123*AM:0.5", &buf)).amount.?);
    // too long: the characters the format allows, from the left
    const long = try parse("SPD*1.0*ACC:CZ9106000000000000000123*RN:" ++ "ě" ++ &@as([40]u8, @splat('y')), &buf);
    try testing.expectEqualStrings("ě" ++ &@as([34]u8, @splat('y')), long.recipient);
    try testing.expectEqual(max_amount, (try parse("SPD*1.0*ACC:CZ9106000000000000000123*AM:9999999.99", &buf)).amount.?);
    // a channel without an address, an address without a channel
    try testing.expectEqual(null, (try parse("SPD*1.0*ACC:CZ9106000000000000000123*NT:P", &buf)).notify);
    try testing.expectEqual(null, (try parse("SPD*1.0*ACC:CZ9106000000000000000123*NTA:5", &buf)).notify);
    try testing.expectEqualStrings("5", (try parse("SPD*1.0*NTA:5*ACC:CZ9106000000000000000123*NT:P", &buf)).notify.?.phone);
}

test "what parse refuses" {
    const acc = "SPD*1.0*ACC:CZ9106000000000000000123*";
    const cases = [_]struct { ParseError, []const u8 }{
        .{ error.NotSpayd, "" },                                                                                           .{ error.NotSpayd, "SPD*2.0*ACC:CZ9106000000000000000123" },
        .{ error.NotSpayd, "SPD*1." },                                                                                     .{ error.NotSpayd, "SPD*1.*ACC:CZ9106000000000000000123" },
        .{ error.NotSpayd, "SPD*1.x*ACC:CZ9106000000000000000123" },                                                       .{ error.NotSpayd, "https://example.org" },
        .{ error.BadAttributes, "SPD*1.0*" },                                                                              .{ error.BadAttributes, "SPD*1.0*AM:1" },
        .{ error.BadAttributes, acc ++ "AM:1*AM:1" },                                                                      .{ error.Malformed, acc ++ "*AM:1" },
        .{ error.Malformed, acc ++ "AM" },                                                                                 .{ error.Malformed, acc ++ ":5" },
        .{ error.Malformed, acc ++ "am:5" },                                                                               .{ error.Malformed, acc ++ "MSG:%4" },
        .{ error.Malformed, acc ++ "MSG:%x1" },                                                                            .{ error.Malformed, acc ++ "MSG:%1x" },
        .{ error.InvalidUtf8, acc ++ "MSG:%ff" },                                                                          .{ error.Malformed, acc ++ "AM:1.234" },
        .{ error.Malformed, acc ++ "AM:.5" },                                                                              .{ error.Malformed, acc ++ "AM:-5" },
        .{ error.Malformed, acc ++ "AM:5,0" },                                                                             .{ error.Malformed, acc ++ "AM:5.x" },
        .{ error.Malformed, acc ++ "AM:" },                                                                                .{ error.AmountTooLarge, acc ++ "AM:10000000" },
        .{ error.AmountTooLarge, acc ++ "AM:99999999999999999999999" },                                                    .{ error.BadDate, acc ++ "DT:2023022" },
        .{ error.BadDate, acc ++ "DT:20230229" },                                                                          .{ error.BadDate, acc ++ "DT:2023022x" },
        .{ error.Malformed, acc ++ "NT:X" },                                                                               .{ error.Malformed, acc ++ "NT:" },
        .{ error.BadNumber, acc ++ "X-PER:x" },                                                                            .{ error.BadNumber, acc ++ "X-VS:12345678901" },
        .{ error.Malformed, acc ++ "ALT-ACC:CZ9106000000000000000123,CZ9106000000000000000123,CZ9106000000000000000123" }, .{ error.BadIban, "SPD*1.0*ACC:CZ9106000000000000000124" },
        .{ error.Malformed, acc ++ "CRC32:" },                                                                             .{ error.Malformed, acc ++ "CRC32:123456789" },
        .{ error.Malformed, acc ++ "CRC32:XYZ" },
        // the right sum with a digit too many; the right sum, then the empty attribute
                                                                                 .{ error.Malformed, acc ++ "CRC32:00D84DCA8" },
        .{ error.Malformed, "SPD*1.0*CRC32:0D84DCA8**ACC:CZ9106000000000000000123" },
    };
    for (cases) |c| {
        var buf: [256]u8 = undefined;
        try testing.expectError(c[0], parse(c[1], &buf));
    }
    var small: [example.len - 1]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, parse(example, &small));
}

test "a key we do not know twice, the checksum over both" {
    // zlib's crc32 of "SPD*1.0*ACC:CZ9106000000000000000123*X-A:1*X-A:1*", the sorted text
    var buf: [128]u8 = undefined;
    _ = try parse("SPD*1.0*X-A:1*ACC:CZ9106000000000000000123*X-A:1*CRC32:F5BE6E8A", &buf);
}

test "a descriptor no QR code holds" {
    const head = "SPD*1.0*ACC:CZ9106000000000000000123";
    var text: [max_text + 1]u8 = @splat('1');
    text[0..head.len].* = head.*;
    text[head.len..][0..5].* = "*X-A:".*;
    var buf: [max_text + 1]u8 = undefined;
    _ = try parse(text[0..max_text], &buf);
    try testing.expectError(error.TooLong, parse(&text, &buf));
}

test "checksums as programs make them" {
    // zlib's crc32 (Python) of: the attributes sorted, the same with a star at
    // the end, as they stand, the same with a star
    const body = "SPD*1.0*ACC:CZ9106000000000000000123*X-VS:5*AM:1.00*CC:CZK*";
    for ([_][]const u8{ "3A3DD2C1", "E5E0E9AF", "FFE878E7", "3728B9F8", "3a3dd2c1" }) |sum| {
        var text: [128]u8 = undefined;
        var buf: [128]u8 = undefined;
        _ = try parse(try std.mem.print(&text, body ++ "CRC32:{s}", .{sum}), &buf);
        // the sum may stand anywhere
        _ = try parse(try std.mem.print(&text, "SPD*1.0*CRC32:{s}*" ++ body[8..], .{sum}), &buf);
        try testing.expectError(error.ChecksumMismatch, parse(try std.mem.print(&text, body ++ "MSG:x*CRC32:{s}", .{sum}), &buf));
    }
}
