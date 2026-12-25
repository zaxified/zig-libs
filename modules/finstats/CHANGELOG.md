# finstats — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** `max_work` is re-exported again (it was renamed by mistake within this same unreleased series); a test reads the three overfitting limits through the module root.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** the two `xirrPrecise` clamp tests count Newton steps (work budget passed to a private function) instead of running the full `max_xirr_work` in a forked child against a wall-clock limit, which failed on a loaded machine.
- **2026-12-25** — **BEHAVIOURAL:** `varHistoric` (and with it `cvarHistoric`) skips NaN returns as missing, as empyrical does, instead of returning NaN. An infinite value, or nothing but NaN, is still NaN.
- **2026-12-25** — **Fix, BEHAVIOURAL:** `gpdRiskEstimates` fitted the generalized Pareto distribution to the raw losses and added the threshold again, inflating VaR and ES. It now fits the excesses over the threshold (strictly above it), `var_p` is a probability over all returns, `gpdVarEs` takes the count of all returns (was: of losses), and there are five zeros when no estimate is possible (empyrical-reloaded `b057c73e6`).
- **2026-12-08** — **NO CONSUMER-VISIBLE CHANGE:** tests only. Whole-module mutation run (1405 mutants, 1273 killed, 132 equivalent or unobservable, none open); the new `src/mutation_test.zig` (81 tests) pins the guards and operators the earlier tests did not observe (`xirrPrecise` Newton step and bracket exits, `gpdRiskEstimates` thresholds, `distOf` percentile positions, the `periodStats` / `tradeStats` wiring, non-finite input handling across `slice`, `calendar` and `ratios`).
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE** (selection result identical; performance pending A/B): `selectNth` (and so `quantileSelect`) delegates to `sort.selectNth` (introselect, `O(n)` worst case) instead of its own quickselect; `sort` is a new dependency. `selectNth` now panics on `k >= xs.len` (it used to sort the tail). Duplicate-code finding #19.
- **2026-11-21** — **Behaviour change:** `montecarloSharpe` now follows quantstats' `montecarlo_sharpe` (read in its Apache-2.0 source): path 0 is the series, the others permutations, and the first return of every path is dropped (`pct_change().dropna()`), so the spread is a leave-one-out spread, about `1/sqrt(n)` of a bootstrap's; `rf` is divided by `ppy`, not compounded; paths without spread are skipped (none left: NaN). The previous with-replacement bootstrap is `montecarloSharpeBootstrap` (same signature, same numbers as the old `montecarloSharpe`). **API addition:** `Frequency` (`daily`/`weekly`/`monthly`/`quarterly`/`yearly`, `periodsPerYear()`: empyrical's annualisation presets).
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the civil-calendar arithmetic (`civilOf`, `daysFromCivil`, `isoDayNumber`'s inline copy) comes from `datefmt` (new dependency, the module's first).
- **2026-11-08** — **BREAKING (step R of the dataframe split): the `Dataset` functions are removed and `finstats` no longer depends on `dataset`.** The plain-slice API of `slice.zig` is now the root surface: every public declaration is re-exported from `finstats` by name (`finstats.xirr(a, dates, flows, values, opening, rate_tol)`, `finstats.riskMetrics(a, rets, opts)` and so on), `finstats.slice` stays as a deprecated alias namespace for one release. Removed: `xirr(a, Dataset, XirrSpec)`, `xirrPrecise(a, Dataset, XirrPreciseSpec)`, `xirrNode`, `xirrPreciseNode`, `annualizeNode`, `omegaRatioNode` (use `omegaRatio`), and the Dataset forms of `twrDaily`, `histogram`, `riskMetrics`, `parametricRisk`, `betaAlpha`, `trackingRisk`, `rollingApply`, `rollingMean`, `rollingVolatility`, `rollingSharpe`, `tradeStats`, `benchmarkStats`, `rollingBetaAlpha`, `monteCarlo`, `correlationMatrix`, `drawdownEpisodes`, `brinsonAttribution`, `periodStats`, `cumulativeReturns`, `drawdownSeries`, together with their spec types (`XirrSpec`, `XirrPreciseSpec`, `TwrSpec`, `HistogramSpec`, `RiskSpec`, `BetaSpec`, `ParametricRiskSpec`, `TrackingSpec`, `OmegaSpec`, `RollingSpec`, `TradeStatsSpec`, `BenchmarkSpec`, `RollingBetaSpec`, `CorrSpec`, `DdEpisodesSpec`, `BrinsonSpec`, `PeriodStatsSpec`, `CumulativeSpec`, `DrawdownSeriesSpec`, `XirrNodeSpec`, `XirrPreciseNodeSpec`, `AnnualizeNodeSpec`). Same names, new signatures (slices instead of a `Dataset` and column names; rows are named structs, `riskMetrics` takes `span_days` from `daySpan` instead of a date column, `correlationMatrix` takes aligned series with NaN for a missing position instead of a long-form table, `drawdownEpisodes` returns row indices). **Error sets:** `finstats.Error` is the slice one, `{ OutOfMemory, TooLarge, LengthMismatch, BadDate, DatesNotSorted }`; `NoSuchColumn` is gone (there are no columns), so a consumer that switches exhaustively over the old `Error` (the analytics consumer) must be updated. **Behaviour that follows from the slice surface:** a date that is not a real ISO date is `error.BadDate` (the Dataset functions read it as 1970-01-01); a NaN flow makes `xirr` answer `XirrNoRoot` (it was dropped); `NaN` marks a missing value where the Dataset functions took a null cell. `dataset` is out of `meta.deps` and of the build row. Tests: the Dataset tests are ported to slices with their oracle vectors and hand-computed values (`src/api_test.zig`, `oracle_test.zig`, `period_test.zig`, `attrib_oracle_test.zig`, `edge_test.zig`, `sweep_test.zig`); the differential Dataset-vs-slice tests and the `dataset.viaRows` test are deleted. `example/main.zig` and `tools/bench.zig` run on slices.
- **2026-11-05** — Tests only, no behaviour change: mutation run over `finstats.slice`'s files, 145 of 152 killed, 6 equivalent, 1 unexplained (`SPEC.md`, Maturity notes). 26 new tests with hand-derived or scipy values. No production defect found.
- **2026-11-05** — **ADDED, parity with quantstats, empyrical, ffn and the Rust `quantstats` crate, all in `finstats.slice`, no change to the `Dataset` functions:** the ratios (`src/ratios.zig`: smart and adjusted Sharpe and Sortino, probabilistic and deflated Sharpe, `normalCdf`, serenity, RAR, outliers, sample skew and kurtosis, `riskOfRuin` in its classical form); calendar, converters, named rolling functions, resampling Monte Carlo, capture, alpha and beta variants, GPD, CDaR, EWMA volatility, Hurst, EVaR (`src/calendar.zig`); `probBacktestOverfitting` (`src/overfit.zig`); `computeExposures`, `perfAttrib` (`src/factor.zig`); `informationRatio`, `treynorRatio`, `greeks`. Replayed against the libraries as black boxes (`tools/*_oracle.py`). The card's parity claim did not hold before this: 35 of the Rust crate's 88 names were missing. An independent review of the new code found nine groups of defects, all fixed before this commit, the worst being a NaN in the benchmark reading as beta 0 in `slice.beta`, a defect the `Dataset` `betaAlpha` still has, because a null there already counts as 0.

- **2026-11-05** — **ADDED, no change to the `Dataset` functions:** `finstats.slice`, the whole module over plain slices with no `dataset` in it: `xirr`, `xirrPrecise`, `twrDaily`, `histogram`, `riskMetrics`, `parametricRisk`, `betaAlpha`, `trackingRisk`, `benchmarkStats`, `brinsonAttribution`, `cumulativeReturns`, `drawdownSeries`, `drawdownEpisodes`, the rolling family with `rollingApplyCtx`, `tradeStats`, `periodStats`, `correlationMatrix`, `pearson`, `monteCarlo`, and as public functions `volatility`, `downsideDeviation`, `varHistoric`, `cvarHistoric`, `ulcerIndex`, `beta`, `rSquared`, `dayNumber`, `daySpan`. Its errors are its own: `error.BadDate` where the `Dataset` functions still read a bad date as 1970-01-01, `error.LengthMismatch`. A NaN flow makes `slice.xirr` answer `XirrNoRoot`; the `Dataset` `xirr` still drops it. The functions already on slices moved to `slice.zig` and stay reachable from the root. Compared with the `Dataset` functions on seeded series in `src/slice_test.zig`.

- **2026-11-05** — Every node runs on a `dataset.Frame` through `dataset.viaRows`; no native `Frame` version, the nodes read a few columns and answer a few rows.

- **2026-11-05** — Anchor EXTERNAL, grade 2: `brinsonAttribution` replayed against FinanceToolkit `get_brinson_fachler_attribution` at 1e-14, edge cases included (`tools/attrib_oracle.py`). No code change. The Sharpe and Sortino quotients of `riskMetrics` remain this module's convention over foreign operands, stated in the SPEC.

- **2026-11-05** — **BEHAVIOURAL, `brinsonAttribution`, for input with unheld or missing segments only:** a segment the portfolio does not hold is now pure allocation, whatever return is stated for it (a stated return gave it selection and interaction that cancelled; a NaN made the whole TOTAL row NaN, which is how FinanceToolkit's own documented table looks as input). A segment outside the benchmark with no return of its own is measured against the benchmark total. A null return where the position exists now answers NaN like a NaN does, it was read as a 0 % return. Sums and fully populated input do not change. New anchors in `src/attrib_oracle_test.zig`: FinanceToolkit's published Brinson-Fachler table, published Modified Dietz examples, and the `riskMetrics` calmar against ffn `PerformanceStats` (`tools/calmar_oracle.py`, 1e-11).

- **2026-11-02** — **BEHAVIOURAL (review fixes of the period-statistics pass):** `riskMetrics` now answers a NaN row for any return below -1 (was finite nonsense such as a -150 % drawdown); the analytics consumer feeds `twr_daily` into it. `sharpeRatio` spread is exactly 0 for a constant series at any length (deviations from the first element; the old running sum gave a Sharpe of 1e14 at n = 10007); `stability(&.{-1})` is NaN; a period count whose reciprocal overflows gives NaN with an rf; the compounded level is renormalised (80 000 periods of -1 % no longer give a CAGR of -1, an overflowing level no longer hides a drawdown); `drawdownSeries` takes its own `DrawdownSeriesSpec` and keeps an explicit `out_name`. Brinson-Fachler term pinned by a hand-worked test; the model's status is "consistency check". Bench re-run: ratios 0.29-0.78.

- **2026-11-02** — **ADDED + BEHAVIOURAL for non-finite input only (survey vs ffn / empyrical / quantstats, grade-2 pass):** new period statistics `sharpeRatio`, `sortinoRatio`, `calmarRatio`, `totalReturn`, `cagrPeriods`, `geometricMean`, `maxDrawdown`, `gainToPain`, `recoveryFactor`, `stability`, `bestReturn`, `worstReturn`, `avgWin`, `avgLoss`, `maxConsecutiveWins`, `maxConsecutiveLosses`, nodes `periodStats`, `cumulativeReturns`, `drawdownSeries`; anchored on empyrical-reloaded 0.5.12, ffn 1.3.0 and quantstats 0.0.86 at 1e-11 (`tools/oracle.py` `periods()`). **Changed:** `riskMetrics` and `tradeStats` now answer NaN for the whole row when any return is NaN or infinite (they mixed finite and NaN cells before); finite input gives the same numbers, `riskMetrics` takes `var95` from a quickselect instead of a full sort (bit-identical value, tested). `twrDaily` and `brinsonAttribution` get independent-model tests (`tools/attrib_model.py`). Edge-case tests (empty, constant, all-negative, NaN/inf, 2 M periods) and a sweep over every new pub function. `tools/bench.zig` measures the module against empyrical on NumPy: ratios 0.22-0.63.

- **2026-10-31** — **CONSUMER-VISIBLE (error set widened):** no-panic sweep + blind review (§ GW). `Error` gains `TooLarge`; new caps (`pub const`, not spec fields — specs come from user files): `max_histogram_bins` 65 536, `max_monte_carlo_cells` 2^25 and `max_monte_carlo_months` 12 000, `max_corr_keys` 1024 and `max_corr_work` 2^28 lookups, `max_rolling_work` 2^30 (rollingApply, rollingBetaAlpha). `xirrPrecise` clamps the Newton budget (`max_newton_iter_cap` 10 000, `max_xirr_work` 2^26 terms) and falls to bisection — no new error. `histogram` no longer hits NaN/`@intFromFloat` UB or infinite edges on a range near the f64 limit; `correlationMatrix` computes the upper triangle and mirrors it; an allocation failure in a pair is `OutOfMemory`, not a `null` cell; NaN sorts last (quantiles, drawdown episodes).

- **2026-10-07** — **BEHAVIOURAL, not breaking — Fixed: `cornishFisherCVaR` (and `parametricRisk`'s `cvar_cf`) overstated the Cornish-Fisher CVaR by up to 1.4e-3 relative** on fat-tailed series: it integrated the CF quantile with a 2000-step trapezoid from p = 1e-9, where the integrand is steep. It is now the exact closed form (the CF cubic against truncated Gaussian moments), within 3.3e-9 of R PerformanceAnalytics' modified-VaR quantile integrated by R; values change in roughly the fourth significant digit, smaller CVaRs. `cornishFisherVaR` is unchanged and now anchored on PerformanceAnalytics too (`tools/cf_oracle.R`).



- **2026-10-04** — ADDED (survey 2026-09-30 gaps), no breaking change: `RiskSpec.rf` (annual
  risk-free rate in the Sharpe/Sortino numerators; default 0 = unchanged); trade statistics
  `winRate`, `payoffRatio`, `profitFactor`, `kellyCriterion`, `tailRatio` + node `tradeStats`;
  `benchmarkStats` (Treynor, up/down capture, empyrical's CAGR-over-subset definition);
  `rollingBetaAlpha`. Every value in the new tests is hand-computed; the ffn reference test now
  also pins `downside` (population divisor, ffn 0.1285982115). Mutation 2026-10-04: 34 mutants,
  31 killed, 2 equivalent, 1 removed with the redundant check it pointed at; 2 tests added.

- **2026-09-17** — `histogram`: two non-answers that looked like answers, both
  reported by a downstream consumer auditing the new pin. ⚠ **Behaviour change**
  (no `Error` widening, so nothing needs recompiling).
  - With **no finite row** — an empty dataset, or a column that is all NaN —
    `lo`/`hi` kept their `+inf`/`-inf` seeds, `span` fell back to 1, and every
    emitted edge was `lo + span*i/bins`, i.e. `+inf`. Since `dataset.toJson`
    maps infinity to `null`, a caller received a SUCCESSFUL dataset describing
    `bins` bins from null to null with zero counts. Now returns an empty
    dataset — columns intact, zero rows — because with no range there are no
    buckets. This is the shape `xirr` raises `error.EmptyWindow` for; a Dataset
    can express "nothing" without an error, so no new error variant. The
    all-NaN case is reachable from this module's own `annualize`, which is NaN
    for a position down more than 100% — the same function cited as motivation
    when NaN binning was fixed on 2026-09-10.
  - **±inf rows are now excluded too**, not just NaN. That 2026-09-10 fix
    skipped NaN in both passes but left infinity in, and an infinite bound
    makes `span` infinite, so `(v - lo) / span` was NaN for **every** row —
    finite ones included — and all of them fell through the `b < 0` clamp into
    bucket 0 while every edge read `-nan`. Measured on `{-inf, 5, 1}`: all
    three rows in bucket 0, identical in Debug, ReleaseSafe and ReleaseFast,
    no mode panicking. Same silent-misbinning defect, reached through the
    other non-finite value.

- **2026-09-10** — A1 audit close-out, 3 findings. (1) `monteCarlo`'s
  scratch-buffer leak on a mid-loop allocation failure was already fixed by
  `91d2744d` (2026-09-01) — verified structurally (the `defer` now runs
  inside the allocation loop, tracked by `made`, instead of after it) and
  confirmed green in the current suite. (2) NEW: `histogram` no longer
  silently bins NaN into bucket 0 — both the min/max pass and the counting
  pass now skip NaN rows entirely, so a NaN value (reachable from this
  module's own `annualize`, which is NaN for a position down more than
  100%) is excluded rather than counted as if it were the minimum. Measured:
  RED (4 counted, including the NaN row) → GREEN (3). (3) NEW: `xirr` /
  `xirrPrecise` (and both node wrappers, via `try`) now return the new
  `error.EmptyWindow` for a zero-row series instead of a confident `0.0` —
  the same "non-answer that looks like an answer" shape the 2026-08-24
  `XirrNoRoot` fix closed for a one-row window, and the shape `xirrNode`'s
  own doc comment already argues against ("a widget showing '–' is the
  point; a bracket bound in a KPI card looks like data"). Additive to
  `XirrError`; module has 0 consumers in the repo (P1). Measured: RED
  (`expected error.EmptyWindow, found 0`) → GREEN, `zig build test-finstats`
  38/38.
- **2026-08-24** — **`xirr` / `xirrPrecise` returned `10.0` for a one-row window. Fixed:
  constant NPV across the bracket is now `error.XirrNoRoot`.** The sign-change check added
  on 2026-08-23 could not see this one. When every cashflow lands on the same date — which
  is what a window narrow enough to hold a single observation collapses to — every discount
  exponent is 0, so NPV is the *constant* Σcf at every rate. Under
  `opening = .value_includes_flow` that constant is exactly 0 (seed −value[0], terminal
  +value[0]), and `nv_lo == 0` read as "a bound IS the root": true, and useless. Every rate
  is a root, so none of them is the answer, and bisection walked its 200 halvings to `hi`
  and handed back **9.99999999968015** — a confident +1000 %, indistinguishable at the call
  site from a real result. Reported by a consumer that hit it against a real database over a
  one-day date range; reproduced here before the fix.
  `bracketHasRoot` now rejects `npv(lo) == npv(hi)` first. The predicate is "NPV is
  constant", not "one row", because the row count is only a proxy: unseeded, the same single
  row gives the constant +1000, a genuine no-root the sign test already rejected. The check
  gates `xirrPrecise` as well, whose Newton phase would otherwise start from a derivative
  that is identically 0. New test *"xirr: a one-row window has NO unique rate — every rate
  is a root, so none of them is the answer"* covers all four entry points.
  **No effect on any series with two or more distinct dates.**

- **2026-08-23** — Three follow-ups to the two entries below, none of which change a number.
  (1) **The measured `rate_tol = null` cost table in `XirrSpec.rate_tol` is now reproducible.**
  It published seven cells and named no construction, and an independent attempt using this
  module's own analogous test as the construction did not reproduce it — four of the seven were
  off by factors of 2–4 (`M = 30` read `0.006` against a measured `0.023`). The doc comment now
  states the construction outright (the two dates, the `flow = value = M` / `value = 1.1·M` shape,
  `opening = .none`, error = |`rate_tol = null` − `rate_tol = 1e-9`| × 100) and carries the table
  re-measured against it, plus two corrections the old prose got wrong: the crossing of a basis
  point is between `M = 100` and `M = 300`, not "around 30", and the fall is not monotone — where
  bisection stops is a chaotic function of scale, so `M = 3` and `M = 10` stop on the identical
  midpoint. New test *"xirr: the cost of `rate_tol = null` is measured here, not quoted"*
  re-derives every published cell, so a comment can no longer drift away from the code.
  (2) **New public constants `bracket_lo` / `bracket_hi` / `default_rate_tol`**, replacing four
  copies of `-0.99`/`10.0` (bisection's starting bracket, both sign-change checks and Newton's
  "stepped outside the bracket" test) and four copies of `1e-9` (the four specs that carry a
  `rate_tol`). Same thesis as unifying `buildCashflows` and `bisect` in the entry below: a
  byte-identical copy is a byte-identical gap, and Newton's bail-out is precisely *why* the four
  bracket sites have to agree. Behaviour-identical — the suite is 33/33 either side, and the table
  test above pins the exact numbers.
  (3) **New test *"xirrPrecise: the same window, against an independent oracle"***. `xirr` had its
  windowed answer checked against the time-weighted return; `xirrPrecise` had no equivalent, even
  though the case the `opening` change exists for — a window whose first row carries a flow, which
  DOES bracket a root and converges on the IRR of a different question — is exactly the one no
  runtime guard can catch. Two cashflows have a closed form, so the Newton path is now held to
  arithmetic at `1e-9` rather than to a second root-finder. Making `xirrPrecise` ignore
  `spec.opening` used to leave the suite green; it now fails that one test and nothing else.
- **2026-08-23** — **BREAKING: `opening` is now a REQUIRED field**, and convergence is measured in
  the answer's units. Three things, all closing gaps left open by the change below it the same day.
  (1) `XirrSpec.opening`, `XirrPreciseSpec.opening` and `XirrNodeSpec.opening` lost their `.none`
  default. The sign-change check added below is a backstop, not a detector: a window whose first
  row happens to carry a flow DOES bracket a root, bisection converges happily, and the finite,
  plausibly-shaped answer belongs to a different question. Nothing at runtime can catch that, so
  the compiler does — omit the field and the call no longer builds. An existing correct caller adds
  `.opening = .none` and gets bit-identical numbers. (2) `rate_tol` (default `1e-9`): bisection
  must narrow the RATE below it, not merely drive `|NPV|` under `1e-2`. That threshold is absolute
  and therefore means something different at every cashflow magnitude — measured across six orders
  of magnitude, it is never bit-stable, and on a series denominated in units of ~0.01 it is met at
  the FIRST midpoint of the bracket, so `xirr` returned **4.505** for a series returning 10 %. Same
  silently-plausible shape as the bracket bound, and the sign-change check cannot see it because
  there genuinely is a root. `rate_tol = null` restores the old absolute-only test exactly, for a
  caller pinned to reproduce old numbers; switching it on moves results by under 1e-8 at 1e6 and
  above, and by as much as the entire answer below ~1. `xirrPrecise`'s Newton phase gained the same
  rate-space return, which is a WORK saving and not an answer change — deleting it leaves the suite
  green, a surviving mutation the test now states rather than hides, because the bisection fallback
  lands in the same place. (3) New `xirrPreciseNode`/`XirrPreciseNodeSpec`, the Newton-first sibling
  of `xirrNode`; the two nodes had been asymmetric since `xirrPrecise` was added.

- **2026-08-23** — **BREAKING: `xirr`, `xirrPrecise` and `xirrNode` return `XirrError`, and no
  longer hand back a bracket bound as if it were an answer.** All three built their cashflow list
  as external flows plus a terminal value, with no opening balance. That is right for an
  inception-to-date series, which starts at ~0. For a series sliced out of the middle of a
  portfolio's life — anything behind a date-range selector — the opening market value appears from
  nowhere, NPV never changes sign inside `[-0.99, 10]`, and the 200-iteration bisection walked to a
  bound and returned it. `10.0` renders as a perfectly confident +1000 %, indistinguishable at the
  call site from a real result, and there was no signal of any kind that it had failed. Two
  separable changes: NPV is now checked for a sign change across the bracket before iterating and
  the answer is `error.XirrNoRoot` when there is none (`Error` is unchanged; the three functions
  return the wider `XirrError = Error || error{XirrNoRoot}`, which is source-compatible for a
  caller that already `try`s but not for one declaring `Error` itself); and the specs gained an
  `opening` mode that seeds the first row's value as a starting position. `opening` is an enum, not
  a bool, because whether `value[0]` already contains row 0's own flow is a property of the
  caller's data that is invisible in the output — a fixture pins the two readings giving opposite
  signs on identical rows.
  The bracket was deliberately not widened — a genuine +1000 % IRR exists on a small position, so
  detection is what was missing, not room.

- **2026-08-23** — **BREAKING: `xirr`, `xirrPrecise` and `xirrNode` return `XirrError`, and no
  longer hand back a bracket bound as if it were an answer.** All three built their cashflow list
  as external flows plus a terminal value, with no opening balance. That is right for an
  inception-to-date series, which starts at ~0. For a series sliced out of the middle of a
  portfolio's life — anything behind a date-range selector — the opening market value appears from
  nowhere, NPV never changes sign inside `[-0.99, 10]`, and the 200-iteration bisection walked to a
  bound and returned it. `10.0` renders as a perfectly confident +1000 %, indistinguishable at the
  call site from a real result, and there was no signal of any kind that it had failed. Two
  separable changes: NPV is now checked for a sign change across the bracket before iterating and
  the answer is `error.XirrNoRoot` when there is none (`Error` is unchanged; the three functions
  return the wider `XirrError = Error || error{XirrNoRoot}`, which is source-compatible for a
  caller that already `try`s but not for one declaring `Error` itself); and the specs gained an
  `opening` mode that seeds the first row's value as a starting position. `opening` is an enum, not
  a bool, because whether `value[0]` already contains row 0's own flow is a property of the
  caller's data that is invisible in the output — a fixture pins the two readings giving opposite
  signs on identical rows. The default `.none` leaves every existing inception-to-date result
  bit-identical: the bisection loop itself is untouched.
  The bracket was deliberately not widened — a genuine +1000 % IRR exists on a small position, so
  detection is what was missing, not room. Note the sign-change check is a backstop and not a
  complete one: a windowed series whose first row happens to carry a flow DOES bracket a root, and
  converges happily on the IRR of a different question. Only `opening` fixes that, and a test says
  so.

- **2026-08-23** — **Fixed the scratch leak in the nine functions the 2026-08-22 pass missed**:
  `histogram`, `betaAlpha`, `monteCarlo` (one buffer per projected month — the largest allocation
  in the module), `correlationMatrix` (three containers plus one hash map per key), its `pearson`
  helper (two lists per MATRIX CELL), `drawdownEpisodes`, `trackingRisk`, `omegaRatioNode` and
  `rollingApply` (so `rollingMean`/`rollingVolatility`/`rollingSharpe` too). The 2026-08-22 test
  named the five functions `example/main.zig` happened to call, so naming them was itself the
  defect: it stayed green while the other nine leaked. It now calls every public function that
  takes an allocator, frees only the Dataset the caller owns, and fails on anything outstanding.
  Removing any one of the fourteen releases individually turns it red — except that
  `drawdownEpisodes` first needed a dip added to the fixture: with a monotonically rising series
  its state machine never appends, so its scratch list never allocated and the call was not
  coverage at all.

- **2026-08-22** — **Fixed a memory leak in five public functions.** `xirr`, `xirrPrecise`,
  `quantile`, `riskMetrics` and `parametricRisk` each allocated scratch from the caller's
  allocator and never released it — a `std.ArrayList` of cashflows, a sorted copy, a column
  extraction. Nothing here caught it: every test in the module runs on an `ArenaAllocator`
  fixture, which bulk-frees regardless, so a function that leaked looked exactly like one
  that did not. A long-lived consumer on any other allocator leaked on every call. Found by
  writing `example/main.zig` against a `DebugAllocator`. A new test on
  `std.testing.allocator` now fails on an outstanding allocation, and was confirmed to go
  red when one of the fixes is reverted.

- **2026-07-18** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this). Modeled on Python `empyrical`
  / `ffn` (design reference, not a test anchor).
- **2026-07-09** — New module: Portfolio/financial statistics over `dataset` —
  XIRR/TWR/risk/beta/Monte-Carlo/correlation matrix.
