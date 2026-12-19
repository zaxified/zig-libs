// SPDX-License-Identifier: MIT

//! The text of an invoice's payment code: a domestic account number turned
//! into an IBAN, the descriptor written, and read back as a payer's program
//! would. Built by `zig build check-examples` against the published module.

const std = @import("std");
const spayd = @import("spayd");

/// A check that survives every optimize mode (an `assert` does not).
fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

pub fn main() !void {
    var iban_buf: [24]u8 = undefined;
    const iban = try spayd.domesticIban(&iban_buf, .cz, "19-2000145399/0800");

    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try spayd.write(&w, &.{
        .account = .{ .iban = iban },
        .amount = 1234_50,
        .currency = "CZK",
        .due = .{ .year = 2026, .month = 12, .day = 31 },
        .message = "Faktura č. 20260001",
        .variable_symbol = "20260001",
    });
    const text = w.buffered();
    std.debug.print("{s}\n", .{text}); // into a QR code, error correction M
    must(std.mem.eql(u8, text, "SPD*1.0*ACC:CZ6508000000192000145399*AM:1234.50*CC:CZK*DT:20261231*MSG:Faktura %C4%8D. 20260001*X-VS:20260001"), @src());

    var back: [1024]u8 = undefined;
    const payment = try spayd.parse(text, &back);
    must(payment.amount.? == 123450, @src());
    must(std.mem.eql(u8, payment.message, "Faktura č. 20260001"), @src());

    // a mistyped account number does not become a payment to somebody else
    must(spayd.domesticIban(&iban_buf, .cz, "19-2000145398/0800") == error.BadAccount, @src());
}
