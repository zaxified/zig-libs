// SPDX-License-Identifier: MIT

//! SPAYD, the Short Payment Descriptor: the text in the payment QR codes of
//! Czech and Slovak invoices ("QR Platba"), written and read.
//!
//!     SPD*1.0*ACC:CZ9106000000000000000123*AM:450.00*CC:CZK*MSG:PLATBA ZA ZBOZI*X-VS:1234567890
//!
//! `write` refuses a payment a bank would misread; `parse` reads a descriptor
//! back. Account numbers in the domestic form ("19-2000145399/0800") become
//! IBANs with `domesticIban`, their check digits verified.
//!
//! Two things go beyond the payment itself. `Payment.extra` carries keys of the
//! payee's own (`X-` and a name), which the format reserves for such things.
//! `Payment.invoice` carries the Chamber of Tax Advisors' "QR Faktura" (the
//! Short Invoice Descriptor, SID) under the key `X-INV`, written and read as
//! that body's format description says: the invoice keys the payment has too
//! (`ACC`, `AM`, `CC`, `DT`, `VS`) stay in the payment, every `*` of the
//! invoice text is `%2A`. A standalone SID (its own QR code, `.sind` file) is
//! not here.

const std = @import("std");
const Writer = std.Io.Writer;

pub const meta = .{
    .doc = "SPAYD (Short Payment Descriptor, the Czech/Slovak \"QR Platba\" text): write with every field checked (IBAN mod 97, symbols, lengths, amount), parse with percent-decoding and checksum, custom X- keys, the QR invoice (SID in X-INV), and Czech/Slovak domestic account numbers (mod 11) to IBAN",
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
    /// A custom key (`Payment.extra`) that is not `X-` and at most 32 capitals,
    /// digits and hyphens, that the format names itself, or that stands twice.
    BadKey,
    /// An invoice (`Payment.invoice`) with an empty `id`, a text with a star
    /// or a `%2A`, or a VAT number that is not letters and digits.
    BadInvoice,
    /// An invoice without a positive amount in its payment: the page says such
    /// an invoice goes into a QR code of its own.
    NoAmount,
};

pub const Account = struct {
    iban: []const u8,
    /// The bank's SWIFT code; empty when not given.
    bic: []const u8 = "",
};

pub const Date = struct { year: u16, month: u8, day: u8 };

/// Where the payee wants to hear of the payment.
pub const Notify = union(enum) { phone: []const u8, email: []const u8 };

/// A key of the payee's own, `X-` and a name: an order id, a shop's mark.
/// The format reserves `X-` for such things; the keys it names itself
/// (`X-VS` ...) have their fields.
pub const Extra = struct { key: []const u8, value: []const u8 };

/// At most this many custom keys go into a descriptor.
pub const max_extra = 8;
const max_extra_key = 32;
const max_extra_value = 140;

/// Treatment of VAT, key `TP` of the invoice descriptor.
pub const TaxMode = enum(u8) { normal = 0, reverse_charge = 1, mixed = 2 };

/// Kind of document, key `TD`.
pub const DocType = enum(u8) {
    non_tax = 0,
    corrective = 1,
    payment_receipt = 2,
    instalment_schedule = 3,
    payment_schedule = 4,
    summary = 5,
    other = 9,
};

/// The base and the tax of one VAT rate, in hundredths of CZK, negative on
/// a corrective document.
pub const Tax = struct { base: ?i64 = null, amount: ?i64 = null };

/// The Chamber of Tax Advisors' "QR Faktura" (the Short Invoice Descriptor,
/// SID) as it goes into a payment under the key `X-INV`. The keys the payment
/// has as well (`ACC`, `AM`, `CC`, `DT`, `VS`) stay in the payment, as the
/// format's integration page says. Empty strings and nulls are left out.
pub const Invoice = struct {
    /// `ID`, the document's number, 1 to 40 characters.
    id: []const u8,
    /// `DD`, the day of issue.
    issued: Date,
    /// `TP`
    tax_mode: ?TaxMode = null,
    /// `TD`
    doc_type: ?DocType = null,
    /// `SA`: the document settles an advance.
    advance: ?bool = null,
    /// `MSG`, what is invoiced, at most 40 characters.
    description: []const u8 = "",
    /// `ON`, the order's number, at most 20 characters.
    order: []const u8 = "",
    /// `VII` and `VIR`: the supplier's and the recipient's VAT number, at most 14 letters and digits.
    supplier_vat: []const u8 = "",
    recipient_vat: []const u8 = "",
    /// `INI` and `INR`: their company numbers, at most 8 digits.
    supplier_id: []const u8 = "",
    recipient_id: []const u8 = "",
    /// `DUZP`, the day of the taxable supply, and `DPPD`, the day the tax is due.
    supply_date: ?Date = null,
    tax_date: ?Date = null,
    /// `TB0`/`T0`, `TB1`/`T1`, `TB2`/`T2`: the basic and the two reduced rates.
    rates: [3]Tax = .{ .{}, .{}, .{} },
    /// `NTB`, supplies without VAT.
    exempt: ?i64 = null,
    /// `FX`, CZK per `FXA` units of the currency, in thousandths.
    rate: ?u64 = null,
    /// `FXA`, at most 5 digits.
    rate_units: ?u32 = null,
    /// `X-SW`, the program that made it, at most 30 characters.
    software: []const u8 = "",
    /// `X-URL`, where the structured invoice is, at most 70 characters.
    url: []const u8 = "",
};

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
    /// Keys of your own; the unused places are null.
    extra: [max_extra]?Extra = @splat(null),
    /// The invoice the payment is for; needs a positive `amount`.
    invoice: ?Invoice = null,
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
    for (p.extra) |maybe| if (maybe) |e| try writeText(w, e.key, e.value);
    if (p.invoice) |inv| try writeInvoice(w, inv);
}

/// Whether `write` takes the payment.
pub fn check(p: *const Payment) Error!void {
    try checkAccount(p.account);
    for (p.alternates) |alt| if (alt) |a| try checkAccount(a);
    if (p.amount) |a| if (a > max_amount) return error.AmountTooLarge;
    try checkCurrency(p.currency);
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
    for (p.extra, 0..) |maybe, i| if (maybe) |e| {
        try checkExtraKey(e.key);
        for (p.extra[0..i]) |earlier| if (earlier) |q| {
            if (std.mem.eql(u8, q.key, e.key)) return error.BadKey;
        };
        try checkLength(e.value, max_extra_value);
    };
    if (p.invoice) |inv| {
        try checkInvoice(inv);
        if ((p.amount orelse 0) == 0) return error.NoAmount;
    }
}

fn checkExtraKey(key: []const u8) Error!void {
    if (key.len < 3 or key.len > max_extra_key or !std.mem.startsWith(u8, key, "X-")) return error.BadKey;
    for (key) |c| switch (c) {
        'A'...'Z', '0'...'9', '-' => {},
        else => return error.BadKey,
    };
    if (std.meta.stringToEnum(Key, key) != null) return error.BadKey;
}

// ── the invoice ─────────────────────────────────────────────────────────────

fn checkInvoice(inv: Invoice) Error!void {
    if (std.mem.trim(u8, inv.id, " \t\r\n").len == 0) return error.BadInvoice;
    try checkSidText(inv.id, 40);
    try checkSidText(inv.description, 40);
    try checkSidText(inv.order, 20);
    try checkSidText(inv.software, 30);
    try checkSidText(inv.url, 70);
    for ([_][]const u8{ inv.supplier_vat, inv.recipient_vat }) |v| {
        if (v.len > 14) return error.BadInvoice;
        for (v) |c| if (!std.ascii.isAlphanumeric(c)) return error.BadInvoice;
    }
    try checkDigits(inv.supplier_id, 8);
    try checkDigits(inv.recipient_id, 8);
    try checkDate(inv.issued);
    if (inv.supply_date) |d| try checkDate(d);
    if (inv.tax_date) |d| try checkDate(d);
    for (inv.rates) |r| {
        if (r.base) |v| if (!decimalFits(v < 0, @abs(v), 2)) return error.AmountTooLarge;
        if (r.amount) |v| if (!decimalFits(v < 0, @abs(v), 2)) return error.AmountTooLarge;
    }
    if (inv.exempt) |v| if (!decimalFits(v < 0, @abs(v), 2)) return error.AmountTooLarge;
    if (inv.rate) |v| if (!decimalFits(false, v, 3)) return error.AmountTooLarge;
    if (inv.rate_units) |n| if (n > 99_999) return error.BadNumber;
}

/// A value of the descriptor: no star and no code for it, or a reader that
/// decodes twice would split the invoice there.
fn checkSidText(s: []const u8, max: usize) error{ TooLong, InvalidUtf8, BadInvoice }!void {
    try checkLength(s, max);
    for (s, 0..) |c, i| {
        if (c == '*') return error.BadInvoice;
        if (c == '%' and i + 2 < s.len and s[i + 1] == '2' and (s[i + 2] == 'A' or s[i + 2] == 'a')) return error.BadInvoice;
    }
}

/// The page allows 18 characters for an amount: sign, digits and the point.
fn decimalFits(negative: bool, magnitude: u64, comptime places: u8) bool {
    var whole = magnitude / std.math.pow(u64, 10, places);
    var digits: usize = 1;
    while (whole >= 10) : (whole /= 10) digits += 1;
    return @as(usize, @intFromBool(negative)) + digits + 1 + places <= 18;
}

fn writeInvoice(w: *Writer, inv: Invoice) Writer.Error!void {
    try w.writeAll("*X-INV:SID%2A1.0");
    try writeInvoiceKeys(w, inv, true);
}

/// The invoice's keys, each led by its separator: `%2A` inside a payment, a
/// plain star in a descriptor of its own (whose values are not coded).
fn writeInvoiceKeys(w: *Writer, inv: Invoice, comptime embedded: bool) Writer.Error!void {
    try sidText(w, embedded, "ID", inv.id);
    try sidDate(w, embedded, "DD", inv.issued);
    if (inv.tax_mode) |m| try w.print((comptime sidSep(embedded)) ++ "TP:{d}", .{@backingInt(m)});
    if (inv.doc_type) |t| try w.print((comptime sidSep(embedded)) ++ "TD:{d}", .{@backingInt(t)});
    if (inv.advance) |a| try w.print((comptime sidSep(embedded)) ++ "SA:{d}", .{@intFromBool(a)});
    try sidText(w, embedded, "MSG", inv.description);
    try sidText(w, embedded, "ON", inv.order);
    try sidText(w, embedded, "VII", inv.supplier_vat);
    try sidText(w, embedded, "INI", inv.supplier_id);
    try sidText(w, embedded, "VIR", inv.recipient_vat);
    try sidText(w, embedded, "INR", inv.recipient_id);
    if (inv.supply_date) |d| try sidDate(w, embedded, "DUZP", d);
    if (inv.tax_date) |d| try sidDate(w, embedded, "DPPD", d);
    inline for (.{ .{ "TB0", "T0" }, .{ "TB1", "T1" }, .{ "TB2", "T2" } }, 0..) |names, i| {
        if (inv.rates[i].base) |v| try sidDecimal(w, embedded, names[0], v, 2);
        if (inv.rates[i].amount) |v| try sidDecimal(w, embedded, names[1], v, 2);
    }
    if (inv.exempt) |v| try sidDecimal(w, embedded, "NTB", v, 2);
    if (inv.rate) |v| try sidDecimal(w, embedded, "FX", @intCast(v), 3);
    if (inv.rate_units) |n| try w.print((comptime sidSep(embedded)) ++ "FXA:{d}", .{n});
    try sidText(w, embedded, "X-SW", inv.software);
    try sidText(w, embedded, "X-URL", inv.url);
}

fn sidSep(comptime embedded: bool) []const u8 {
    return if (embedded) "%2A" else "*";
}

fn sidText(w: *Writer, comptime embedded: bool, key: []const u8, value: []const u8) Writer.Error!void {
    const v = std.mem.trim(u8, value, " \t\r\n");
    if (v.len == 0) return;
    try w.print((comptime sidSep(embedded)) ++ "{s}:", .{key});
    if (embedded) try writeEscaped(w, v) else try w.writeAll(v);
}

fn sidDate(w: *Writer, comptime embedded: bool, key: []const u8, d: Date) Writer.Error!void {
    try w.print((comptime sidSep(embedded)) ++ "{s}:{d:0>4}{d:0>2}{d:0>2}", .{ key, d.year, d.month, d.day });
}

fn sidDecimal(w: *Writer, comptime embedded: bool, key: []const u8, v: i64, comptime places: u8) Writer.Error!void {
    const scale = std.math.pow(u64, 10, places);
    const mag: u64 = @abs(v);
    const fmt = comptime std.fmt.comptimePrint(sidSep(embedded) ++ "{{s}}:{{s}}{{d}}.{{d:0>{d}}}", .{places});
    try w.print(fmt, .{ key, if (v < 0) "-" else "", mag / scale, mag % scale });
}

// ── the descriptor of its own ───────────────────────────────────────────────

/// The "QR Faktura" descriptor as a text of its own (the content of a `.sind`
/// file, or of a QR code): the invoice and the keys it shares with a payment.
/// Inside a payment those go into the payment instead (`Payment.invoice`).
pub const Sid = struct {
    invoice: Invoice,
    /// `ACC`, the account to pay into.
    account: ?Account = null,
    /// `AM`, in hundredths, negative on a corrective document.
    amount: ?i64 = null,
    /// `CC`
    currency: []const u8 = "",
    /// `DT`, the due date.
    due: ?Date = null,
    /// `VS`, at most 10 digits.
    variable_symbol: []const u8 = "",
};

/// Extension of a file that holds a descriptor.
pub const sind_extension = ".sind";
/// Its MIME type.
pub const sind_mime = "application/x-shortinvoicedescriptor";

/// Writes `SID*1.0*ID:...*...*`, the values as they are (the descriptor's own
/// form is not percent-coded), a star behind each attribute, no `CRC32` (see
/// the SPEC).
pub fn writeSid(w: *Writer, s: *const Sid) (Error || Writer.Error)!void {
    try checkSid(s);
    try w.writeAll("SID*1.0");
    try writeInvoiceKeys(w, s.invoice, false);
    if (s.amount) |v| try sidDecimal(w, false, "AM", v, 2);
    try sidText(w, false, "VS", s.variable_symbol);
    try sidText(w, false, "CC", s.currency);
    if (s.due) |d| try sidDate(w, false, "DT", d);
    if (s.account) |a| {
        try w.writeAll("*ACC:");
        try writeAccount(w, a);
    }
    try w.writeAll("*");
}

/// Whether `writeSid` takes the descriptor.
pub fn checkSid(s: *const Sid) Error!void {
    try checkInvoice(s.invoice);
    for ([_][]const u8{ s.invoice.id, s.invoice.description, s.invoice.order, s.invoice.software, s.invoice.url }) |t| {
        for (std.mem.trim(u8, t, " \t\r\n")) |c| if (c < ' ' or c == 0x7f) return error.BadInvoice; // a line break would split a file
    }
    if (s.account) |a| try checkAccount(a);
    if (s.amount) |v| if (!decimalFits(v < 0, @abs(v), 2)) return error.AmountTooLarge;
    try checkCurrency(s.currency);
    if (s.due) |d| try checkDate(d);
    try checkDigits(s.variable_symbol, 10);
}

fn checkCurrency(c: []const u8) Error!void {
    if (c.len == 0) return;
    if (c.len != 3) return error.BadCurrency;
    for (c) |ch| if (!std.ascii.isUpper(ch)) return error.BadCurrency;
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
    try writeEscaped(w, v);
}

fn writeEscaped(w: *Writer, v: []const u8) Writer.Error!void {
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

/// The keys this module has a field for.
const Key = enum { ACC, @"ALT-ACC", AM, CC, DT, MSG, RN, RF, PT, NT, NTA, CRC32, @"X-PER", @"X-VS", @"X-SS", @"X-KS", @"X-ID", @"X-URL", @"X-INV" };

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
        const key = std.meta.stringToEnum(Key, attribute[0..colon]) orelse {
            if (!std.mem.startsWith(u8, attribute[0..colon], "X-")) continue;
            try checkExtraKey(attribute[0..colon]);
            const name = buf[used..][0..colon]; // the key stands in `buf` too
            @memcpy(name, attribute[0..colon]);
            used += colon;
            const decoded = try decode(attribute[colon + 1 ..], buf[used..]);
            used += decoded.len;
            const value = clip(std.mem.trim(u8, decoded, " \t\r\n"), max_extra_value);
            for (p.extra) |maybe| if (maybe) |e| {
                if (std.mem.eql(u8, e.key, name)) return error.BadAttributes;
            };
            if (value.len == 0) continue; // left out, as when written
            const slot = for (&p.extra) |*e| {
                if (e.* == null) break e;
            } else return error.TooLong;
            slot.* = .{ .key = name, .value = value };
            continue;
        };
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
            .DT => p.due = try parseDate(v),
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
            .@"X-INV" => p.invoice = try parseSidText(v, null),
        }
    }
    if (!seen.contains(.ACC)) return error.BadAttributes;
    if (channel) |c| if (address.len > 0) {
        p.notify = if (c == 'P') .{ .phone = address } else .{ .email = address };
    };
    try check(&p);
    return p;
}

fn parseDate(v: []const u8) error{BadDate}!Date {
    if (v.len != 8) return error.BadDate;
    checkDigits(v, 8) catch return error.BadDate;
    return .{
        .year = std.fmt.parseInt(u16, v[0..4], 10) catch unreachable,
        .month = std.fmt.parseInt(u8, v[4..6], 10) catch unreachable,
        .day = std.fmt.parseInt(u8, v[6..8], 10) catch unreachable,
    };
}

const SidKey = enum { ID, DD, TP, TD, SA, MSG, ON, VII, INI, VIR, INR, DUZP, DPPD, TB0, T0, TB1, T1, TB2, T2, NTB, FX, FXA, CRC32, @"X-SW", @"X-URL" };

/// The keys a descriptor of its own has beside the invoice's.
const SharedKey = enum { ACC, AM, CC, DT, VS };

const Shared = struct {
    seen: std.EnumSet(SharedKey) = .empty,
    account: ?Account = null,
    amount: ?i64 = null,
    currency: []const u8 = "",
    due: ?Date = null,
    variable_symbol: []const u8 = "",
};

/// Reads a descriptor of its own: `SID*1.0*ID:...*DD:...*`, as the content of a
/// `.sind` file or a QR code holds it (white space around it is dropped). The
/// values are taken as they stand, nothing is percent-decoded; they stand in
/// `text`. Keys we do not know are passed over, a later 1.x is read, texts too
/// long are cut, a star behind the last value is allowed. A `CRC32` is only
/// read for its shape (the SPEC says why).
pub fn parseSid(text: []const u8) ParseError!Sid {
    const t = std.mem.trim(u8, text, " \t\r\n");
    if (t.len > max_text) return error.TooLong;
    if (!std.unicode.utf8ValidateSlice(t)) return error.InvalidUtf8; // `cut` needs it
    var shared: Shared = .{};
    const inv = try parseSidText(t, &shared);
    const s: Sid = .{
        .invoice = inv,
        .account = shared.account,
        .amount = shared.amount,
        .currency = shared.currency,
        .due = shared.due,
        .variable_symbol = shared.variable_symbol,
    };
    try checkSid(&s);
    return s;
}

/// The text of `X-INV`, already decoded, or a descriptor of its own (then
/// `shared` takes its own keys): `SID*1.0*ID:...*DD:...`. Inside a payment, keys
/// of the payment itself (`AM`, `ACC` ...) and keys we do not know are passed
/// over; the descriptor's own `CRC32` is only read for its shape: the page does
/// not say whether it covers the descriptor as embedded or as it stands alone,
/// and the payment's checksum covers these bytes anyway.
fn parseSidText(text: []const u8, shared: ?*Shared) ParseError!Invoice {
    if (!std.mem.startsWith(u8, text, "SID*1.")) return error.Malformed;
    const version_end = std.mem.findScalarPos(u8, text, 6, '*') orelse text.len;
    if (version_end == 6) return error.Malformed;
    for (text[6..version_end]) |c| if (!std.ascii.isDigit(c)) return error.Malformed;

    var seen: std.EnumSet(SidKey) = .empty;
    var inv: Invoice = .{ .id = "", .issued = .{ .year = 0, .month = 0, .day = 0 } };
    var it = std.mem.splitScalar(u8, text[@min(version_end + 1, text.len)..], '*');
    while (it.next()) |attribute| {
        if (attribute.len == 0) {
            if (it.peek() == null) break; // the star behind the last value
            return error.Malformed;
        }
        const colon = std.mem.findScalar(u8, attribute, ':') orelse return error.Malformed;
        if (colon == 0) return error.Malformed;
        for (attribute[0..colon]) |c| switch (c) {
            'A'...'Z', '-', '0'...'9' => {},
            else => return error.Malformed,
        };
        const key = std.meta.stringToEnum(SidKey, attribute[0..colon]) orelse {
            const sk = std.meta.stringToEnum(SharedKey, attribute[0..colon]) orelse continue;
            const sh = shared orelse continue;
            if (sh.seen.contains(sk)) return error.BadAttributes;
            sh.seen.insert(sk);
            const sv = std.mem.trim(u8, attribute[colon + 1 ..], " \t\r\n");
            switch (sk) {
                .ACC => sh.account = splitAccount(sv),
                .AM => sh.amount = try parseDecimal(sv, 2, true),
                .CC => sh.currency = sv,
                .DT => sh.due = try parseDate(sv),
                .VS => sh.variable_symbol = sv,
            }
            continue;
        };
        if (seen.contains(key)) return error.BadAttributes;
        seen.insert(key);
        const v = std.mem.trim(u8, attribute[colon + 1 ..], " \t\r\n");
        switch (key) {
            .ID => inv.id = clip(v, 40),
            .DD => inv.issued = try parseDate(v),
            .TP => inv.tax_mode = try parseCode(TaxMode, v),
            .TD => inv.doc_type = try parseCode(DocType, v),
            .SA => inv.advance = (try parseCode(enum(u8) { no, yes }, v)) == .yes,
            .MSG => inv.description = clip(v, 40),
            .ON => inv.order = clip(v, 20),
            .VII => inv.supplier_vat = v,
            .INI => inv.supplier_id = v,
            .VIR => inv.recipient_vat = v,
            .INR => inv.recipient_id = v,
            .DUZP => inv.supply_date = try parseDate(v),
            .DPPD => inv.tax_date = try parseDate(v),
            .TB0 => inv.rates[0].base = try parseDecimal(v, 2, true),
            .T0 => inv.rates[0].amount = try parseDecimal(v, 2, true),
            .TB1 => inv.rates[1].base = try parseDecimal(v, 2, true),
            .T1 => inv.rates[1].amount = try parseDecimal(v, 2, true),
            .TB2 => inv.rates[2].base = try parseDecimal(v, 2, true),
            .T2 => inv.rates[2].amount = try parseDecimal(v, 2, true),
            .NTB => inv.exempt = try parseDecimal(v, 2, true),
            .FX => inv.rate = @intCast(try parseDecimal(v, 3, false)),
            .FXA => {
                checkDigits(v, 5) catch return error.Malformed;
                if (v.len == 0) return error.Malformed;
                inv.rate_units = std.fmt.parseInt(u32, v, 10) catch unreachable;
            },
            .CRC32 => {
                if (v.len != 8) return error.Malformed;
                for (v) |c| if (!std.ascii.isHex(c)) return error.Malformed;
            },
            .@"X-SW" => inv.software = clip(v, 30),
            .@"X-URL" => inv.url = clip(v, 70),
        }
    }
    if (!seen.contains(.ID) or !seen.contains(.DD)) return error.BadAttributes;
    return inv;
}

fn parseCode(comptime E: type, v: []const u8) error{Malformed}!E {
    if (v.len != 1 or !std.ascii.isDigit(v[0])) return error.Malformed;
    return std.enums.fromInt(E, v[0] - '0') orelse error.Malformed;
}

/// "-12.5" as -1250 with two places; at most 18 characters, as written.
fn parseDecimal(v: []const u8, comptime places: u8, signed: bool) ParseError!i64 {
    const negative = signed and std.mem.startsWith(u8, v, "-");
    const digits = if (negative) v[1..] else v;
    const dot = std.mem.findScalar(u8, digits, '.') orelse digits.len;
    const decimals = if (dot < digits.len) digits[dot + 1 ..] else "";
    if (dot == 0 or decimals.len > places) return error.Malformed;
    checkDigits(digits[0..dot], digits.len) catch return error.Malformed;
    checkDigits(decimals, places) catch return error.Malformed;
    const scale = std.math.pow(u64, 10, places);
    const whole = std.fmt.parseInt(u64, digits[0..dot], 10) catch return error.AmountTooLarge;
    var fraction: u64 = 0;
    for (0..places) |i| fraction = fraction * 10 + if (i < decimals.len) decimals[i] - '0' else 0;
    const magnitude = std.math.mul(u64, whole, scale) catch return error.AmountTooLarge;
    // whole * scale can fit while adding the decimals does not
    const total = std.math.add(u64, magnitude, fraction) catch return error.AmountTooLarge;
    if (!decimalFits(negative, total, places)) return error.AmountTooLarge;
    const signed_value: i64 = @intCast(total);
    return if (negative) -signed_value else signed_value;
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

/// `cut`, then no white space at the end: a cut can leave some there.
fn clip(v: []const u8, max: usize) []const u8 {
    return std.mem.trimEnd(u8, cut(v, max), " \t\r\n");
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
    // zlib's crc32 of "SPD*1.0*ACC:CZ9106000000000000000123*Y-A:1*Y-A:1*", the sorted text
    // (a custom key, `X-`, twice is refused: see "custom keys on reading")
    var buf: [128]u8 = undefined;
    _ = try parse("SPD*1.0*Y-A:1*ACC:CZ9106000000000000000123*Y-A:1*CRC32:" ++ "A547F140", &buf);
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

// ── custom keys and the invoice ─────────────────────────────────────────────

inline fn repeat(comptime s: []const u8, comptime n: usize) *const [s.len * n]u8 {
    const made = comptime blk: {
        var out: [s.len * n]u8 = undefined;
        for (0..n) |i| @memcpy(out[i * s.len ..][0..s.len], s);
        break :blk out;
    };
    return &made;
}

test "custom X- keys are written in order and read back" {
    var p = base;
    p.extra[0] = .{ .key = "X-ORDER", .value = "A 1" };
    p.extra[2] = .{ .key = "X-SHOP-2", .value = " é%*+ " };
    p.extra[1] = .{ .key = "X-EMPTY", .value = "  " }; // left out
    const text = "SPD*1.0*ACC:CZ9106000000000000000123*X-ORDER:A 1*X-SHOP-2:%C3%A9%25%2A%2B";
    try expectWritten(text, p);
    var buf: [text.len]u8 = undefined;
    const q = try parse(text, &buf);
    try testing.expectEqualStrings("X-ORDER", q.extra[0].?.key);
    try testing.expectEqualStrings("A 1", q.extra[0].?.value);
    try testing.expectEqualStrings("X-SHOP-2", q.extra[1].?.key);
    try testing.expectEqualStrings("é%*+", q.extra[1].?.value);
    try testing.expectEqual(null, q.extra[2]);
    // keys of the format are fields, not custom ones; the checksum counts all
    var sum: [128]u8 = undefined;
    _ = try parse(try std.mem.print(&sum, "SPD*1.0*ACC:CZ9106000000000000000123*AM:495.00*X-A:b*CRC32:{s}", .{"F1AA1DD2"}), &buf);
    try testing.expectError(error.ChecksumMismatch, parse(try std.mem.print(&sum, "SPD*1.0*ACC:CZ9106000000000000000123*AM:495.00*X-A:c*CRC32:{s}", .{"F1AA1DD2"}), &buf));
    // too long a value is cut, a space around it dropped, an empty one left out
    const cut_text = "SPD*1.0*ACC:CZ9106000000000000000123*X-A: " ++ "ě" ++ &@as([150]u8, @splat('y')) ++ " *X-B:*X-C:%20%20";
    var big: [cut_text.len]u8 = undefined;
    const r = try parse(cut_text, &big);
    try testing.expectEqualStrings("ě" ++ &@as([139]u8, @splat('y')), r.extra[0].?.value);
    try testing.expectEqual(null, r.extra[1]);
    // a cut that leaves a space at the end drops it, so that it reads back as written
    const spaced = "SPD*1.0*ACC:CZ9106000000000000000123*X-A:" ++ repeat("y", 139) ++ "%20zz";
    var again: [spaced.len]u8 = undefined;
    try testing.expectEqualStrings(repeat("y", 139), (try parse(spaced, &again)).extra[0].?.value);
}

test "what custom keys refuse" {
    const Case = struct { Error, Extra };
    const cases = [_]Case{
        .{ error.BadKey, .{ .key = "", .value = "1" } },
        .{ error.BadKey, .{ .key = "X-", .value = "1" } },
        .{ error.BadKey, .{ .key = "ORDER", .value = "1" } },
        .{ error.BadKey, .{ .key = "x-order", .value = "1" } },
        .{ error.BadKey, .{ .key = "X-OR DER", .value = "1" } },
        .{ error.BadKey, .{ .key = "X-OR:DER", .value = "1" } },
        .{ error.BadKey, .{ .key = "X-" ++ repeat("A", 31), .value = "1" } },
        .{ error.BadKey, .{ .key = "X-VS", .value = "1" } }, // a field of its own
        .{ error.BadKey, .{ .key = "X-INV", .value = "1" } },
        .{ error.BadKey, .{ .key = "X-URL", .value = "1" } },
        .{ error.TooLong, .{ .key = "X-A", .value = &@as([141]u8, @splat('y')) } },
        .{ error.InvalidUtf8, .{ .key = "X-A", .value = "\xff" } },
    };
    for (cases) |c| {
        var p = base;
        p.extra[3] = c[1];
        var buf: [512]u8 = undefined;
        var w: Writer = .fixed(&buf);
        try testing.expectError(c[0], write(&w, &p));
        try testing.expectEqual(0, w.buffered().len);
    }
    var p = base;
    p.extra[0] = .{ .key = "X-A", .value = "1" };
    p.extra[5] = .{ .key = "X-A", .value = "2" };
    try testing.expectError(error.BadKey, check(&p));
    // the longest key and value are fine
    p.extra[5] = .{ .key = "X-" ++ repeat("A", 30), .value = &@as([140]u8, @splat('y')) };
    try check(&p);
}

test "custom keys on reading: duplicates, too many, shapes" {
    var buf: [1024]u8 = undefined;
    const acc = "SPD*1.0*ACC:CZ9106000000000000000123*";
    try testing.expectError(error.BadAttributes, parse(acc ++ "X-A:1*X-B:2*X-A:3", &buf));
    try testing.expectError(error.Malformed, parse(acc ++ "X-", &buf));
    try testing.expectError(error.BadKey, parse(acc ++ "X-:1", &buf));
    try testing.expectError(error.BadKey, parse(acc ++ "X-" ++ repeat("A", 31) ++ ":1", &buf));
    try testing.expectError(error.BadKey, parse(acc ++ "X-" ++ repeat("A", 31) ++ ":", &buf)); // empty: still refused
    try testing.expectError(error.Malformed, parse(acc ++ "X-a:1", &buf)); // not even a key
    const eight = acc ++ "X-1:1*X-2:1*X-3:1*X-4:1*X-5:1*X-6:1*X-7:1*X-8:1";
    const p = try parse(eight, &buf);
    try testing.expectEqualStrings("X-8", p.extra[7].?.key);
    try testing.expectError(error.TooLong, parse(eight ++ "*X-9:1", &buf));
    // other keys, not X-, are still passed over
    try testing.expectEqual(null, (try parse(acc ++ "ZZ:1*X0:1", &buf)).extra[0]);
}

const invoice_1 = Invoice{
    .id = "012150672",
    .issued = .{ .year = 2015, .month = 12, .day = 1 },
    .tax_mode = .normal,
    .supplier_vat = "CZ60194383",
    .supplier_id = "60194383",
    .recipient_vat = "CZ12345678",
    .supply_date = .{ .year = 2015, .month = 12, .day = 1 },
    .rates = .{ .{ .base = 40909, .amount = 8591 }, .{}, .{} },
};
const payment_1: Payment = .{
    .account = .{ .iban = "CZ3103000000270016060243" },
    .amount = 49500,
    .currency = "CZK",
    .due = .{ .year = 2015, .month = 12, .day = 17 },
    .variable_symbol = "012150672",
    .invoice = invoice_1,
};

test "the Chamber of Tax Advisors' first example, read as the page prints it" {
    // https://www.kdpcr.cz/informace/qr-faktura/priklady, "Příklad 1" (the page's own
    // space after `X-INV:` and its line breaks left out)
    const page = "SPD*1.0*CC:CZK*ACC:CZ3103000000270016060243*AM:495.00*DT:20151217*X-VS:012150672*X-INV:SID%2A1.0%2A" ++
        "ID:012150672%2ADD:20151201%2ATP:0%2AVII:CZ60194383%2AINI:60194383%2AVIR:CZ12345678%2A" ++
        "DUZP:20151201%2ATB0:409.09%2AT0:85.91*";
    var buf: [page.len]u8 = undefined;
    try testing.expectEqualDeep(payment_1, try parse(page, &buf));
    // written in our order, and the same again
    const ours = "SPD*1.0*ACC:CZ3103000000270016060243*AM:495.00*CC:CZK*DT:20151217*X-VS:012150672*X-INV:SID%2A1.0%2A" ++
        "ID:012150672%2ADD:20151201%2ATP:0%2AVII:CZ60194383%2AINI:60194383%2AVIR:CZ12345678%2A" ++
        "DUZP:20151201%2ATB0:409.09%2AT0:85.91";
    try expectWritten(ours, payment_1);
    var buf2: [ours.len]u8 = undefined;
    try testing.expectEqualDeep(payment_1, try parse(ours, &buf2));
}

test "the second example: every key, a message with spaces and accents unescaped" {
    // "Příklad 2" of the same page. As printed it has an empty attribute (`%2A%2A` after
    // `DUZP`) and the due date 2018 for an invoice of 2014; the first is
    // refused (below), the second is the page's typo and is read as it stands.
    const page = "SPD*1.0*AM:61189.00*X-VS:3310001054*DT:20180412*CC:CZK*ACC:CZ9701000000007098760287+KOMBCZPP*X-INV:" ++
        "SID%2A1.0%2AID:2001401154%2ADD:20140404%2ATP:0%2AVII:CZ25568736%2AINI:25568736%2AINR:25568736%2AVIR:CZ25568736%2A" ++
        "DUZP:20140404%2ATB0:26492.70%2AT0:5563.47%2ATB1:25333.10%2AT1:3799.97%2ANTB:-0.24%2A" ++
        "TD:9%2ASA:0%2AX-SW:MoneyS5-1.7.1%2AMSG:Dodávka vybavení interiéru hotelu Kamzík*";
    const want: Payment = .{
        .account = .{ .iban = "CZ9701000000007098760287", .bic = "KOMBCZPP" },
        .amount = 6118900,
        .currency = "CZK",
        .due = .{ .year = 2018, .month = 4, .day = 12 },
        .variable_symbol = "3310001054",
        .invoice = .{
            .id = "2001401154",
            .issued = .{ .year = 2014, .month = 4, .day = 4 },
            .tax_mode = .normal,
            .doc_type = .other,
            .advance = false,
            .description = "Dodávka vybavení interiéru hotelu Kamzík",
            .supplier_vat = "CZ25568736",
            .supplier_id = "25568736",
            .recipient_vat = "CZ25568736",
            .recipient_id = "25568736",
            .supply_date = .{ .year = 2014, .month = 4, .day = 4 },
            .rates = .{ .{ .base = 2649270, .amount = 556347 }, .{ .base = 2533310, .amount = 379997 }, .{} },
            .exempt = -24,
            .software = "MoneyS5-1.7.1",
        },
    };
    var buf: [page.len]u8 = undefined;
    try testing.expectEqualDeep(want, try parse(page, &buf));
    var out: [1024]u8 = undefined;
    var w: Writer = .fixed(&out);
    try write(&w, &want);
    var buf2: [1024]u8 = undefined;
    try testing.expectEqualDeep(want, try parse(w.buffered(), &buf2));
    // the page's empty attribute
    const typo = std.mem.replaceOwned(u8, testing.allocator, page, "DUZP:20140404%2A", "DUZP:20140404%2A%2A") catch unreachable;
    defer testing.allocator.free(typo);
    var big: [1024]u8 = undefined;
    try testing.expectError(error.Malformed, parse(typo, &big));
}

test "an invoice with every key, and the checksum over it" {
    const full: Invoice = .{
        .id = "F 1/2024",
        .issued = .{ .year = 2024, .month = 2, .day = 29 },
        .tax_mode = .mixed,
        .doc_type = .corrective,
        .advance = true,
        .description = "a:b %",
        .order = "OBJ1",
        .supplier_vat = "CZ1",
        .recipient_vat = "SK2020",
        .supplier_id = "1",
        .recipient_id = "12345678",
        .supply_date = .{ .year = 2024, .month = 2, .day = 28 },
        .tax_date = .{ .year = 2024, .month = 3, .day = 1 },
        .rates = .{ .{ .base = -100, .amount = -21 }, .{ .base = 1, .amount = 0 }, .{ .base = 200, .amount = 40 } },
        .exempt = 5,
        .rate = 25_123,
        .rate_units = 100,
        .software = "SW 1",
        .url = "HTTPS://A.B/C",
    };
    var p: Payment = .{ .account = .{ .iban = "CZ9106000000000000000123" }, .amount = 1, .invoice = full };
    const text = "SPD*1.0*ACC:CZ9106000000000000000123*AM:0.01*X-INV:SID%2A1.0%2AID:F 1/2024%2ADD:20240229%2ATP:2%2ATD:1%2ASA:1" ++
        "%2AMSG:a:b %25%2AON:OBJ1%2AVII:CZ1%2AINI:1%2AVIR:SK2020%2AINR:12345678%2ADUZP:20240228%2ADPPD:20240301" ++
        "%2ATB0:-1.00%2AT0:-0.21%2ATB1:0.01%2AT1:0.00%2ATB2:2.00%2AT2:0.40%2ANTB:0.05%2AFX:25.123%2AFXA:100%2AX-SW:SW 1%2AX-URL:HTTPS://A.B/C";
    try expectWritten(text, p);
    var buf: [text.len]u8 = undefined;
    try testing.expectEqualDeep(p, try parse(text, &buf));
    // a text with a plus or a percent sign survives the two codes
    p.invoice.?.description = "1+1 %2B";
    var out: [1024]u8 = undefined;
    var w: Writer = .fixed(&out);
    try write(&w, &p);
    var buf2: [1024]u8 = undefined;
    try testing.expectEqualDeep(p, try parse(w.buffered(), &buf2));
    // zlib's crc32 of the sorted text
    var sum: [256]u8 = undefined;
    const base_text = "SPD*1.0*ACC:CZ9106000000000000000123*AM:495.00*X-INV:SID%2A1.0%2AID:1%2ADD:20240229";
    _ = try parse(try std.mem.print(&sum, base_text ++ "*CRC32:6B2C0F13", .{}), &buf2);
    try testing.expectError(error.ChecksumMismatch, parse(try std.mem.print(&sum, base_text ++ "%2AON:1*CRC32:6B2C0F13", .{}), &buf2));
}

test "what an invoice refuses on writing" {
    const ok = invoice_1;
    const Case = struct { Error, Invoice };
    var cases: [40]Case = undefined;
    var n: usize = 0;
    const add = struct {
        fn add(c: []Case, i: *usize, err: Error, comptime field: []const u8, v: @FieldType(Invoice, field)) void {
            c[i.*] = .{ err, ok };
            @field(c[i.*][1], field) = v;
            i.* += 1;
        }
    }.add;
    add(&cases, &n, error.BadInvoice, "id", "");
    add(&cases, &n, error.BadInvoice, "id", " \n");
    add(&cases, &n, error.BadInvoice, "id", "A*B");
    add(&cases, &n, error.BadInvoice, "id", "A%2AB");
    add(&cases, &n, error.BadInvoice, "id", "A%2aB");
    add(&cases, &n, error.BadInvoice, "description", "%2A");
    add(&cases, &n, error.BadInvoice, "supplier_vat", "CZ 1");
    add(&cases, &n, error.BadInvoice, "recipient_vat", "CZ" ++ repeat("1", 13));
    add(&cases, &n, error.BadInvoice, "supplier_vat", "CZ-1");
    add(&cases, &n, error.TooLong, "id", repeat("1", 41));
    add(&cases, &n, error.TooLong, "description", repeat("1", 41));
    add(&cases, &n, error.TooLong, "order", repeat("1", 21));
    add(&cases, &n, error.TooLong, "software", repeat("1", 31));
    add(&cases, &n, error.TooLong, "url", repeat("1", 71));
    add(&cases, &n, error.InvalidUtf8, "order", "\xff");
    add(&cases, &n, error.BadNumber, "supplier_id", "123456789");
    add(&cases, &n, error.BadNumber, "recipient_id", "12a");
    add(&cases, &n, error.BadNumber, "recipient_id", "123456789");
    add(&cases, &n, error.BadNumber, "rate_units", 100_000);
    add(&cases, &n, error.BadDate, "issued", .{ .year = 2023, .month = 2, .day = 29 });
    add(&cases, &n, error.BadDate, "supply_date", .{ .year = 2023, .month = 2, .day = 29 });
    add(&cases, &n, error.BadDate, "tax_date", .{ .year = 2023, .month = 13, .day = 1 });
    add(&cases, &n, error.AmountTooLarge, "rates", .{ .{ .base = 100_000_000_000_000_000 }, .{}, .{} });
    add(&cases, &n, error.AmountTooLarge, "rates", .{ .{ .base = -10_000_000_000_000_000 }, .{}, .{} });
    add(&cases, &n, error.AmountTooLarge, "rates", .{ .{}, .{ .amount = -10_000_000_000_000_000 }, .{} });
    add(&cases, &n, error.AmountTooLarge, "rates", .{ .{}, .{}, .{ .base = 100_000_000_000_000_000 } });
    add(&cases, &n, error.AmountTooLarge, "rates", .{ .{}, .{}, .{ .amount = -10_000_000_000_000_000 } });
    add(&cases, &n, error.AmountTooLarge, "exempt", -10_000_000_000_000_000);
    add(&cases, &n, error.AmountTooLarge, "rate", 100_000_000_000_000_000);
    for (cases[0..n]) |c| {
        var p = payment_1;
        p.invoice = c[1];
        var buf: [1024]u8 = undefined;
        var w: Writer = .fixed(&buf);
        try testing.expectError(c[0], write(&w, &p));
        try testing.expectEqual(0, w.buffered().len);
    }
    var p = payment_1;
    p.amount = null;
    try testing.expectError(error.NoAmount, check(&p));
    p.amount = 0;
    try testing.expectError(error.NoAmount, check(&p));
    // the largest amounts the 18 characters hold, negative and not
    p.amount = 1;
    p.invoice.?.rates = .{ .{ .base = 99_999_999_999_999_999 }, .{ .base = -9_999_999_999_999_999 }, .{} };
    p.invoice.?.exempt = 99_999_999_999_999_999;
    p.invoice.?.rate = 99_999_999_999_999_999;
    p.invoice.?.rate_units = 99_999;
    p.invoice.?.id = repeat("1", 40);
    p.invoice.?.description = repeat("ě", 40);
    p.invoice.?.order = repeat("1", 20);
    p.invoice.?.software = repeat("1", 30);
    p.invoice.?.url = repeat("1", 70);
    p.invoice.?.supplier_vat = repeat("A", 14);
    p.invoice.?.supplier_id = repeat("1", 8);
    try check(&p);
    var out: [2048]u8 = undefined;
    var w: Writer = .fixed(&out);
    try write(&w, &p);
    var buf: [2048]u8 = undefined;
    try testing.expectEqualDeep(p, try parse(w.buffered(), &buf));
}

test "an invoice's texts: white space around, percent signs that are not a star" {
    var p = payment_1;
    p.invoice.?.description = " a \n";
    p.invoice.?.id = "\t012150672 ";
    var out: [1024]u8 = undefined;
    var w: Writer = .fixed(&out);
    try write(&w, &p);
    try testing.expect(std.mem.find(u8, w.buffered(), "X-INV:SID%2A1.0%2AID:012150672%2ADD:20151201%2ATP:0%2AMSG:a%2AVII") != null);
    // a percent sign, a code that is not the star's, one cut off at the end
    for ([_][]const u8{ "%", "%2", "%1A", "%2B", "50%", "%A2", "%22A" }) |text| {
        p.invoice.?.description = text;
        var again: Writer = .fixed(&out);
        try write(&again, &p);
        var buf: [1024]u8 = undefined;
        try testing.expectEqualStrings(text, (try parse(again.buffered(), &buf)).invoice.?.description);
    }
}

test "what parse takes and refuses inside X-INV" {
    var buf: [1024]u8 = undefined;
    const head = "SPD*1.0*ACC:CZ9106000000000000000123*AM:1*X-INV:SID%2A1.0%2A";
    // shared keys and keys of ours or others' are passed over, the star behind the last is allowed
    const p = try parse(head ++ "AM:5%2AID:1%2AACC:X%2AZZ:1%2AX-OTHER:2%2ADD:20240229%2AVS:12%2A", &buf);
    try testing.expectEqualStrings("1", p.invoice.?.id);
    try testing.expectEqual(100, p.amount.?);
    try testing.expectEqualStrings("1", (try parse(head ++ "ID: 1 %2ADD:20240229%2A", &buf)).invoice.?.id);
    // a longer text than the format allows is cut, a number is not
    const long = try parse(head ++ "ID:" ++ repeat("y", 50) ++ "%2ADD:20240229%2AMSG:" ++ repeat("ě", 50) ++ "%2AON:" ++ repeat("y", 30) ++ "%2AX-SW:" ++ repeat("y", 40) ++ "%2AX-URL:" ++ repeat("y", 80), &buf);
    try testing.expectEqualStrings(repeat("y", 40), long.invoice.?.id);
    try testing.expectEqualStrings(repeat("ě", 40), long.invoice.?.description);
    try testing.expectEqualStrings(repeat("y", 20), long.invoice.?.order);
    try testing.expectEqualStrings(repeat("y", 30), long.invoice.?.software);
    try testing.expectEqualStrings(repeat("y", 70), long.invoice.?.url);
    const spaced = try parse(head ++ "ID:1%2ADD:20240229%2AMSG:" ++ repeat("y", 39) ++ "%20zz", &buf);
    try testing.expectEqualStrings(repeat("y", 39), spaced.invoice.?.description);
    // a later 1.x, a SID in lower case numbers of a CRC32
    _ = try parse("SPD*1.0*ACC:CZ9106000000000000000123*AM:1*X-INV:SID%2A1.7%2AID:1%2ADD:20240229%2ACRC32:1234abCD", &buf);
    const cases = [_]struct { ParseError, []const u8 }{
        .{ error.Malformed, "X-INV:" },
        .{ error.Malformed, "X-INV:PAY%2A1.0%2AID:1%2ADD:20240229" },
        .{ error.Malformed, "X-INV:SID*1.0*ID:1*DD:20240229" }, // the stars are the descriptor's own
        .{ error.Malformed, "X-INV:SID%2A2.0%2AID:1%2ADD:20240229" },
        .{ error.Malformed, "X-INV:SID%2A1." },
        .{ error.Malformed, "X-INV:SID%2A1.%2AID:1%2ADD:20240229" },
        .{ error.Malformed, "X-INV:SID%2A1.x%2AID:1%2ADD:20240229" },
        .{ error.BadAttributes, "X-INV:SID%2A1.0" },
        .{ error.BadAttributes, "X-INV:SID%2A1.0%2AID:1" },
        .{ error.BadAttributes, "X-INV:SID%2A1.0%2ADD:20240229" },
        .{ error.BadAttributes, "X-INV:SID%2A1.0%2AID:1%2AID:2%2ADD:20240229" },
        .{ error.BadInvoice, "X-INV:SID%2A1.0%2AID:%2ADD:20240229" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2A%2ADD:20240229" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2A:5%2ADD:20240229" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2Aid:1%2ADD:20240229" },
        .{ error.BadDate, "X-INV:SID%2A1.0%2AID:1%2ADD:2024022" },
        .{ error.BadDate, "X-INV:SID%2A1.0%2AID:1%2ADD:20240230" },
        .{ error.BadDate, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ADUZP:2024" },
        .{ error.BadDate, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ADPPD:" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATP:3" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATP:" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATP:00" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATP:x" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATD:6" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ASA:2" },
        .{ error.BadNumber, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2AINI:123456789" },
        .{ error.BadInvoice, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2AVII:CZ-1" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2AFXA:" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2AFXA:123456" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2AFXA:1x" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ACRC32:1234ABC" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ACRC32:1234ABCG" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATB0:" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATB0:-" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATB0:.5" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATB0:1.234" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATB0:1.x" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATB0:x" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATB0:1,5" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATB0:--1" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2AFX:-1" },
        .{ error.Malformed, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2AFX:1.2345" },
        .{ error.AmountTooLarge, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATB0:1000000000000000" },
        .{ error.AmountTooLarge, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATB0:-100000000000000" },
        .{ error.AmountTooLarge, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATB0:99999999999999999999" },
        .{ error.AmountTooLarge, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2AFX:1000000000000000" },
        .{ error.AmountTooLarge, "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATB0:18446744073709551615" },
    };
    for (cases) |c| {
        var t: [512]u8 = undefined;
        const full = try std.mem.print(&t, "SPD*1.0*ACC:CZ9106000000000000000123*AM:1*{s}", .{c[1]});
        try testing.expectError(c[0], parse(full, &buf));
    }
    // the amount: an invoice without one in its payment is refused on reading too
    try testing.expectError(error.NoAmount, parse("SPD*1.0*ACC:CZ9106000000000000000123*X-INV:SID%2A1.0%2AID:1%2ADD:20240229", &buf));
    // the shortest amounts the page shows: no point, a negative with decimals
    const q = try parse(head ++ "ID:1%2ADD:20240229%2ATB0:3000%2AT0:630%2ATB1:-2.5%2AFX:1", &buf);
    try testing.expectEqual(300000, q.invoice.?.rates[0].base.?);
    try testing.expectEqual(63000, q.invoice.?.rates[0].amount.?);
    try testing.expectEqual(-250, q.invoice.?.rates[1].base.?);
    try testing.expectEqual(1000, q.invoice.?.rate.?);
}

// ── the descriptor of its own ───────────────────────────────────────────────

fn sidWritten(buf: []u8, s: Sid) ![]const u8 {
    var w: Writer = .fixed(buf);
    try writeSid(&w, &s);
    return w.buffered();
}

const sid_1: Sid = .{
    .invoice = .{
        .id = "012150672",
        .issued = .{ .year = 2015, .month = 12, .day = 1 },
        .tax_mode = .normal,
        .supplier_vat = "CZ60194383",
        .supplier_id = "60194383",
        .recipient_vat = "CZ12345678",
        .supply_date = .{ .year = 2015, .month = 12, .day = 1 },
        .rates = .{ .{ .base = 40900, .amount = 8591 }, .{}, .{} },
    },
    .account = .{ .iban = "CZ3103000000270016060243" },
    .amount = 49500,
    .currency = "CZK",
    .due = .{ .year = 2015, .month = 12, .day = 17 },
    .variable_symbol = "012150672",
};

test "a published descriptor of its own, read, written, read again" {
    // SpaydParserLibTests/SindTests.cs (MIT), the string of the page's first example
    const published = "SID*1.0*ID:012150672*DD:20151201*TP:0*AM:495.00*VS:012150672*VII:CZ60194383*INI:60194383*" ++
        "VIR:CZ12345678*DUZP:20151201*DT:20151217*TB0:409.00*T0:85.91*CC:CZK*ACC:CZ3103000000270016060243*";
    try testing.expectEqualDeep(sid_1, try parseSid(published));
    var buf: [512]u8 = undefined;
    const ours = "SID*1.0*ID:012150672*DD:20151201*TP:0*VII:CZ60194383*INI:60194383*VIR:CZ12345678*DUZP:20151201*TB0:409.00*T0:85.91" ++
        "*AM:495.00*VS:012150672*CC:CZK*DT:20151217*ACC:CZ3103000000270016060243*";
    try testing.expectEqualStrings(ours, try sidWritten(&buf, sid_1));
    try testing.expectEqualDeep(sid_1, try parseSid(ours));
}

test "the second published descriptor: a negative base, an account with a bank code" {
    // SpaydParserLibTests/SindTests.cs (MIT), the page's second example; it has no `MSG`
    const published = "SID*1.0*ID:2001401154*DD:20140404*TP:0*AM:61189.00*VS:3310001054*VII:CZ25568736*INI:25568736*INR:25568736*" ++
        "VIR:CZ25568736*DUZP:20140404*DT:20140412*TB0:26492.70*T0:5563.47*TB1:25333.10*T1:3799.97*NTB:-0.24*CC:CZK*TD:0*SA:0*" ++
        "ACC:CZ9701000000007098760287+KOMBCZPP*X-SW:MoneyS5-1.7.1";
    const s = try parseSid(published); // no star behind the last value: allowed
    try testing.expectEqual(@as(?i64, -24), s.invoice.exempt);
    try testing.expectEqual(@as(?bool, false), s.invoice.advance);
    try testing.expectEqual(@as(?DocType, .non_tax), s.invoice.doc_type);
    try testing.expectEqualStrings("KOMBCZPP", s.account.?.bic);
    try testing.expectEqualStrings("MoneyS5-1.7.1", s.invoice.software);
    var buf: [512]u8 = undefined;
    try testing.expectEqualDeep(s, try parseSid(try sidWritten(&buf, s)));
}

test "every key of a descriptor of its own, a corrective document with a negative total" {
    const s: Sid = .{
        .invoice = .{
            .id = "F 1/2024",
            .issued = .{ .year = 2024, .month = 2, .day = 29 },
            .tax_mode = .mixed,
            .doc_type = .corrective,
            .advance = true,
            .description = "a:b % +1 č",
            .order = "OBJ1",
            .supplier_vat = "CZ1",
            .recipient_vat = "SK2020",
            .supplier_id = "1",
            .recipient_id = "12345678",
            .supply_date = .{ .year = 2024, .month = 2, .day = 28 },
            .tax_date = .{ .year = 2024, .month = 3, .day = 1 },
            .rates = .{ .{ .base = -100, .amount = -21 }, .{ .base = 1, .amount = 0 }, .{ .base = 200, .amount = 40 } },
            .exempt = 5,
            .rate = 25_123,
            .rate_units = 100,
            .software = "SW 1",
            .url = "HTTPS://A.B/C",
        },
        .account = .{ .iban = "CZ9106000000000000000123", .bic = "KOMBCZPP" },
        .amount = -12345,
        .currency = "EUR",
        .due = .{ .year = 2024, .month = 3, .day = 31 },
        .variable_symbol = "9",
    };
    const text = "SID*1.0*ID:F 1/2024*DD:20240229*TP:2*TD:1*SA:1*MSG:a:b % +1 č*ON:OBJ1*VII:CZ1*INI:1*VIR:SK2020*INR:12345678" ++
        "*DUZP:20240228*DPPD:20240301*TB0:-1.00*T0:-0.21*TB1:0.01*T1:0.00*TB2:2.00*T2:0.40*NTB:0.05*FX:25.123*FXA:100*X-SW:SW 1" ++
        "*X-URL:HTTPS://A.B/C*AM:-123.45*VS:9*CC:EUR*DT:20240331*ACC:CZ9106000000000000000123+KOMBCZPP*";
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings(text, try sidWritten(&buf, s));
    try testing.expectEqualDeep(s, try parseSid(text));
    // the amount alone, at its largest: 18 characters with the sign
    var big = s;
    big.amount = -9_999_999_999_999_999; // -99999999999999.99
    try testing.expectEqualDeep(big, try parseSid(try sidWritten(&buf, big)));
}

test "a star is the separator in a descriptor of its own and %2A inside a payment" {
    const inv = sid_1.invoice;
    // inside a payment the stars are %2A, the keys the payment has stay out
    var p: Payment = .{ .account = sid_1.account.?, .amount = 49500, .invoice = inv };
    var buf: [1024]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try write(&w, &p);
    try testing.expect(std.mem.find(u8, w.buffered(), "X-INV:SID%2A1.0%2AID:012150672%2A") != null);
    try testing.expect(std.mem.find(u8, w.buffered(), "%2AAM:") == null);
    // read as a descriptor of its own, the same payment text is not one
    try testing.expectError(error.Malformed, parseSid(w.buffered()));
    // a payment's X-INV is read with the shared keys passed over, even twice
    var buf2: [256]u8 = undefined;
    const twice = "SPD*1.0*ACC:CZ9106000000000000000123*AM:1.00*X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2AAM:5%2AAM:7%2AACC:x";
    try testing.expectEqual(@as(u64, 100), (try parse(twice, &buf2)).amount.?);
    // a percent code in a value of its own is just text, and then not allowed
    try testing.expectError(error.BadInvoice, parseSid("SID*1.0*ID:1*DD:20240229*MSG:a%2Ab"));
    const lit = try parseSid("SID*1.0*ID:1*DD:20240229*MSG:a%20b%");
    try testing.expectEqualStrings("a%20b%", lit.invoice.description);
    p.invoice.?.description = "a*b";
    var w2: Writer = .fixed(&buf);
    try testing.expectError(error.BadInvoice, write(&w2, &p));
}

test "a .sind file: white space around, the constants" {
    const file = "\r\n SID*1.0*ID:1*DD:20240229*AM: 1.5 \r\n";
    const s = try parseSid(file);
    try testing.expectEqual(@as(?i64, 150), s.amount);
    try testing.expectEqualStrings(".sind", sind_extension);
    try testing.expectEqualStrings("application/x-shortinvoicedescriptor", sind_mime);
    // keys we do not know, and a later 1.x, are passed over
    _ = try parseSid("SID*1.7*ID:1*DD:20240229*ZZ:1*X-WHAT:2*ZZ:3");
}

test "the CRC32 of a descriptor of its own is read for its shape only" {
    const head_sid = "SID*1.0*ID:1*DD:20240229*";
    _ = try parseSid(head_sid ++ "CRC32:1234ABCD*");
    _ = try parseSid(head_sid ++ "CRC32:00000000");
    try testing.expectError(error.Malformed, parseSid(head_sid ++ "CRC32:1234ABC*"));
    try testing.expectError(error.Malformed, parseSid(head_sid ++ "CRC32:1234ABCG*"));
    try testing.expectError(error.BadAttributes, parseSid(head_sid ++ "CRC32:1234ABCD*CRC32:1234ABCD*"));
}

test "what parseSid refuses" {
    const ok = "SID*1.0*ID:1*DD:20240229";
    _ = try parseSid(ok);
    const cases = [_]struct { text: []const u8, err: anyerror }{
        .{ .text = "", .err = error.Malformed },
        .{ .text = "SID*", .err = error.Malformed },
        .{ .text = "SID*2.0*ID:1*DD:20240229", .err = error.Malformed },
        .{ .text = "SID*1*ID:1*DD:20240229", .err = error.Malformed },
        .{ .text = "SID*1.x*ID:1*DD:20240229", .err = error.Malformed },
        .{ .text = "SID*1.*ID:1*DD:20240229", .err = error.Malformed },
        .{ .text = "SPD*1.0*ID:1*DD:20240229", .err = error.Malformed },
        .{ .text = "sid*1.0*ID:1*DD:20240229", .err = error.Malformed },
        .{ .text = "SID*1.0*DD:20240229", .err = error.BadAttributes },
        .{ .text = "SID*1.0*ID:1", .err = error.BadAttributes },
        .{ .text = "SID*1.0", .err = error.BadAttributes },
        .{ .text = ok ++ "*ID:2", .err = error.BadAttributes },
        .{ .text = ok ++ "*AM:1.00*AM:2.00", .err = error.BadAttributes },
        .{ .text = ok ++ "*VS:1*VS:1", .err = error.BadAttributes },
        .{ .text = ok ++ "*CC:CZK*CC:CZK", .err = error.BadAttributes },
        .{ .text = ok ++ "*DT:20240301*DT:20240301", .err = error.BadAttributes },
        .{ .text = ok ++ "*ACC:CZ9106000000000000000123*ACC:CZ9106000000000000000123", .err = error.BadAttributes },
        .{ .text = "SID*1.0*ID:1*DD:20240230", .err = error.BadDate },
        .{ .text = "SID*1.0*ID:1*DD:2024022", .err = error.BadDate },
        .{ .text = ok ++ "*DT:20241301", .err = error.BadDate },
        .{ .text = ok ++ "*DUZP:abcdefgh", .err = error.BadDate },
        .{ .text = ok ++ "*AM:1.234", .err = error.Malformed },
        .{ .text = ok ++ "*AM:abc", .err = error.Malformed },
        .{ .text = ok ++ "*AM:", .err = error.Malformed },
        .{ .text = ok ++ "*AM:.5", .err = error.Malformed },
        .{ .text = ok ++ "*AM:--1", .err = error.Malformed },
        .{ .text = ok ++ "*AM:1,5", .err = error.Malformed },
        .{ .text = ok ++ "*AM:1234567890123456.00", .err = error.AmountTooLarge },
        .{ .text = ok ++ "*AM:-99999999999999999", .err = error.AmountTooLarge },
        .{ .text = ok ++ "*CC:czk", .err = error.BadCurrency },
        .{ .text = ok ++ "*CC:CZ", .err = error.BadCurrency },
        .{ .text = ok ++ "*VS:12345678901", .err = error.BadNumber },
        .{ .text = ok ++ "*VS:12x", .err = error.BadNumber },
        .{ .text = ok ++ "*ACC:CZ9106000000000000000124", .err = error.BadIban },
        .{ .text = ok ++ "*ACC:", .err = error.BadIban },
        .{ .text = ok ++ "*ACC:CZ9106000000000000000123+KOMB", .err = error.BadBic },
        .{ .text = ok ++ "**AM:1.00", .err = error.Malformed },
        .{ .text = ok ++ "*AM", .err = error.Malformed },
        .{ .text = ok ++ "*:1", .err = error.Malformed },
        .{ .text = ok ++ "*am:1", .err = error.Malformed },
        .{ .text = ok ++ "*TP:3", .err = error.Malformed },
        .{ .text = ok ++ "*SA:2", .err = error.Malformed },
        .{ .text = ok ++ "*MSG:a\x01b", .err = error.BadInvoice },
        .{ .text = ok ++ "*MSG:a\nb", .err = error.BadInvoice },
        .{ .text = ok ++ "*MSG:\xff", .err = error.InvalidUtf8 },
        .{ .text = ok ++ "*VII:CZ-1", .err = error.BadInvoice },
        .{ .text = "SID*1.0*ID:*DD:20240229", .err = error.BadInvoice },
    };
    for (cases) |c| {
        if (parseSid(c.text)) |_| {
            std.debug.print("accepted: {s}\n", .{c.text});
            return error.TestUnexpectedResult;
        } else |err| try testing.expectEqual(c.err, err);
    }
    // longer than a QR code holds
    var long: [max_text + 1]u8 = @splat('A');
    @memcpy(long[0..ok.len], ok);
    try testing.expectError(error.TooLong, parseSid(&long));
    // cut, as the format says: 41 characters of a message
    const cutd = try parseSid(ok ++ "*MSG:" ++ &@as([41]u8, @splat('x')));
    try testing.expectEqual(@as(usize, 40), cutd.invoice.description.len);
}

test "what writeSid refuses leaves the writer untouched" {
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    var s = sid_1;
    s.invoice.id = "";
    try testing.expectError(error.BadInvoice, writeSid(&w, &s));
    s = sid_1;
    s.invoice.description = "a*b";
    try testing.expectError(error.BadInvoice, writeSid(&w, &s));
    s.invoice.description = "a\nb";
    try testing.expectError(error.BadInvoice, writeSid(&w, &s));
    s = sid_1;
    s.account = .{ .iban = "CZ9106000000000000000124" };
    try testing.expectError(error.BadIban, writeSid(&w, &s));
    s = sid_1;
    s.amount = 100_000_000_000_000_000;
    try testing.expectError(error.AmountTooLarge, writeSid(&w, &s));
    s.amount = -100_000_000_000_000_000;
    try testing.expectError(error.AmountTooLarge, writeSid(&w, &s));
    s = sid_1;
    s.currency = "cz";
    try testing.expectError(error.BadCurrency, writeSid(&w, &s));
    s = sid_1;
    s.due = .{ .year = 2024, .month = 2, .day = 30 };
    try testing.expectError(error.BadDate, writeSid(&w, &s));
    s = sid_1;
    s.variable_symbol = "12345678901";
    try testing.expectError(error.BadNumber, writeSid(&w, &s));
    s.variable_symbol = "1a";
    try testing.expectError(error.BadNumber, writeSid(&w, &s));
    s = sid_1;
    s.invoice.issued = .{ .year = 2024, .month = 13, .day = 1 };
    try testing.expectError(error.BadDate, writeSid(&w, &s));
    try testing.expectEqual(@as(usize, 0), w.buffered().len);
    // only the invoice: nothing else is written
    const only = try sidWritten(&buf, .{ .invoice = .{ .id = " 7 ", .issued = .{ .year = 2024, .month = 1, .day = 2 } } });
    try testing.expectEqualStrings("SID*1.0*ID:7*DD:20240102*", only);
    // a trailing line break in a text is dropped like any white space
    var t = sid_1;
    t.invoice.description = "x\n";
    try testing.expect(std.mem.find(u8, try sidWritten(&buf, t), "*MSG:x*") != null);
}

test "descriptor of its own: control characters in each text, the sign of an amount, the length of a currency, the size limit" {
    var buf: [512]u8 = undefined;
    var w: Writer = .fixed(&buf);
    inline for (.{ "id", "description", "order", "software", "url" }) |field| {
        inline for (.{ "a\x01b", "a\x7fb", "a\nb" }) |bad| {
            var s = sid_1;
            @field(s.invoice, field) = bad;
            try testing.expectError(error.BadInvoice, writeSid(&w, &s));
        }
        var ok = sid_1;
        @field(ok.invoice, field) = "a b"; // a space is not a control character
        _ = try sidWritten(&buf, ok);
    }
    // the sign counts in the 18 characters: 15 digits fit, with a minus they do not
    var s = sid_1;
    s.amount = 99_999_999_999_999_999; // 999999999999999.99
    _ = try sidWritten(&buf, s);
    s.amount = -99_999_999_999_999_999;
    try testing.expectError(error.AmountTooLarge, writeSid(&w, &s));
    s.amount = -10_000_000_000_000_000; // 100000000000000.00: 15 digits, the sign makes 19
    try testing.expectError(error.AmountTooLarge, writeSid(&w, &s));
    s.amount = 10_000_000_000_000_000;
    _ = try sidWritten(&buf, s);
    // a currency of four letters, of two
    s = sid_1;
    s.currency = "CZKK";
    try testing.expectError(error.BadCurrency, writeSid(&w, &s));
    // a text of exactly `max_text` bytes is read, one more is not
    const head = "SID*1.0*ID:1*DD:20240229*ZZ:";
    var big: [max_text + 1]u8 = @splat('A');
    @memcpy(big[0..head.len], head);
    _ = try parseSid(big[0..max_text]);
    try testing.expectError(error.TooLong, parseSid(&big));
}

test "sweep: an invoice amount at the edge of u64 is refused, not overflowed" {
    var buf: [128]u8 = undefined;
    // whole * 100 still fits in 64 bits; adding the decimals does not.
    try testing.expectError(error.AmountTooLarge, parseSid("SID*1.0*ID:1*DD:20240101*AM:184467440737095516.99*"));
    try testing.expectError(error.AmountTooLarge, parseSid("SID*1.0*ID:1*DD:20240101*FX:18446744073709551.999*"));
    try testing.expectError(error.AmountTooLarge, parse("SPD*1.0*ACC:CZ6508000000192000145399*AM:1*X-INV:SID%2A1.0%2AID:1%2ADD:20240101%2ATB0:-184467440737095516.99", &buf));
}
