# numseries

**Document number series:** a pattern such as `{YY}{MM}{DD}{####}` (→ `2612160123`), the period
the counter restarts in (derived from the pattern's date tokens), and the next number kept in
PostgreSQL — **gapless**, inside the transaction that stores the document, so a rollback gives
the number back; or as a **sequence**, outside any transaction, fast and with gaps. Numbers read
back (`match`), a gap list for an audit, the digits for a payment reference.

- **Model after:** Frappe/ERPNext naming series (the pattern tokens), Odoo `ir.sequence`
  (`no_gap` vs standard, a counter per date range), and Czech ERPs' číselné řady (Pohoda,
  iDoklad, Fakturoid: date tokens, yearly reset, a number of ≤ 10 digits that doubles as the
  variabilní symbol). **Platform:** any. **Role:** client. **Concurrency:** reentrant (state is
  in the database). **Deps:** `pg`.
- **Status: in development** (a new module; its first consumer is a business UI, whose default for
  issued invoices is `{YY}{MM}{DD}{####}`, daily, gapless).

## Use

```zig
const numseries = @import("numseries");

const invoices: numseries.Series = .{ .code = "FV", .pattern = try .parse("{YY}{MM}{DD}{####}") };
const store: numseries.Store = .{}; // table "numseries_counter"
try store.ensure(conn);

_ = try conn.exec("BEGIN", .{});
var buf: [numseries.max_len]u8 = undefined;
const number = try store.next(conn, invoices, issue_date, &buf); // last, just before the INSERT
_ = try conn.exec("INSERT INTO invoice (number, …) VALUES ($1, …)", .{ .values = &.{ number, … } });
_ = try conn.exec("COMMIT", .{});
```

| Pattern | Resets | Example | Digits |
|---|---|---|---|
| `{YY}{MM}{DD}{####}` | daily | 2612160123 | 10 (= VS) |
| `{YYYY}{######}` | yearly | 2026000123 | 10 (= VS) |
| `FV-{YYYY}/{####}` | yearly | FV-2026/0123 | `digitsOnly` → 20260123 |
| `{YYYY}{MM}{DD}{####}` | daily | 202612160123 | 12 (too long for a VS) |

A gapless series hands out its numbers one transaction at a time (the counter row is locked until
COMMIT or ROLLBACK): take the number last, keep the transaction short, and never delete a numbered
document — void it. `sequence` series (orders, quotes) take no lock and may have gaps.

**Fiscal year.** `.fiscal_start_month = .april` makes `{YYYY}`/`{YY}` and the yearly reset follow a year
that starts in April and is named by the year it starts in (`.fiscal_label = .end`: the year it ends in);
`{MM}` stays the calendar month. Changing the start month of a running series gives it fresh counters.

**Explained gaps.** `store.explainGap(conn, series, date, number, "cancelled", used)` records why a number
taken earlier is not in use (`used`: the counters your documents carry); `store.gaps(conn, arena, series,
date, used, max)` lists the gaps with their reasons. `ensure` creates the table `numseries_gap` for them.

## Verify

```
scripts/modtest numseries          # patterns, periods, matching, gaps
zig build interop-numseries        # counters on the pinned PostgreSQL, 8 concurrent writers
```

Provenance: original work of the zig-libs authors (MIT). The pattern tokens follow the public
documentation of Frappe's naming series and Czech invoicing tools, the gapless/sequence split
Odoo's documented `ir.sequence` implementations; no code from any of them was used, so no
`NOTICE` entry is required (root [`NOTICE`](../../NOTICE) §0).
