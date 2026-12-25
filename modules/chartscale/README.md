# chartscale

**The arithmetic of a chart's axes**, on exact decimals: round ticks and nice ends of a value axis, the places of
categories, the steps of a date axis, stacks and percent shares. No drawing, no text, no allocation.

- **Model after:** D3 (`ticks`, `linear.nice`, `band`, `timeTicks`, `stackOffsetDiverging`). **Platform:** any.
  **Role:** util. **Concurrency:** reentrant. **Deps:** `decimal`, `datefmt`.
- **Status: in development** (a new module).

## Use

```zig
const chartscale = @import("chartscale");

// The value axis of bars: zero is in, the ends are round.
// `low` at most zero and `high` at least zero, so that the axis starts or ends there.
const axis = try chartscale.nice(low, high, 5, .{ .whole = counting });
const y: chartscale.Linear = .{ .lo = axis.lo, .hi = axis.hi, .from = bottom, .to = top };
for (0..axis.step.count) |i| line(y.pos(axis.step.at(@intCast(i))), axis.step.places());

// Categories side by side.
const x = chartscale.Band.init(months, left, right, 0.2, 0.1);
bar(x.pos(i), x.width);
const under_mouse = x.hit(mouse_x); // ?usize

// Months without gaps, and which of them get a label.
const step = try chartscale.dateStep(first_day, last_day, 6, .month);
var it = try chartscale.dates(first_day, last_day, .month);
while (it.next()) |day| if (try chartscale.labelled(day, .month, step)) label(day);

// A position back to a value: to the places of the axis, held inside it.
const v = try y.invert(mouse_y, .{ .places = axis.step.places(), .clamp = true });

// Bars on whole pixels, what is left over shared half and half.
const px = chartscale.Band.initRound(months, left, right, 0.2, 0.1, 0.5);

// A logarithmic axis, ends above zero.
const log_y: chartscale.Log = .{ .lo = low, .hi = high, .from = bottom, .to = top };
const marks = try chartscale.logTicks(low, high, 10);
for (0..marks.count()) |i| line(log_y.pos(marks.at(@intCast(i))).?, marks.places(@intCast(i)));
// Its ends on whole powers of ten, and a position back to a value.
const decades = try chartscale.logNice(low, high);
const u = try log_y.invert(mouse_y, .{ .clamp = true }); // 12 significant digits

// Hours and minutes. Null: the range asks for days (`dateStep`).
if (try chartscale.clockStep(start, end, 6, .minute)) |every| {
    var clock = try chartscale.clockTicks(start, end, every);
    const x_of: chartscale.Linear = .{ .lo = try chartscale.seconds(start), .hi = try chartscale.seconds(end), .from = left, .to = right };
    while (clock.next()) |at| mark(x_of.pos(try chartscale.seconds(at)), at.hour, at.minute);
}

try chartscale.stack(values_of_one_category, parts); // positive up, negative down
try chartscale.shares(values, percents, 1);          // add up to exactly 100
```

- A tick is `(first + i) * factor * 10^power` with factor 1, 2 or 5: exact, and `places` says how many decimals to print.
  No step is finer than the last place of a `Decimal` (10^-12).
- Ends given upside down give the same ticks from the top down. Equal ends give that one value; `want` 0 gives none.
- `nice` with `want` 1 around zero has no step that stays; it gives the first widening (-1..1 → -2..2), D3 the ends as
  they were.
- A date is a `datefmt.DateParts` (year, month and day; the clock functions also read the time), years 1..9999.
  Weeks start on Monday.
- Times are your own clock, without a time zone. Daylight saving is yours: on a change of clocks an hour is missing
  or repeated, and the ticks do not know.

## Verify

```
scripts/modtest chartscale
CHARTSCALE_FUZZ=200000 scripts/modtest chartscale --fresh   # the fuzz driver
zig build bench-chartscale                                  # against D3 under bun
```

Provenance: ported from D3 (ISC), with its test cases; terms and commits in [`NOTICE`](NOTICE).
