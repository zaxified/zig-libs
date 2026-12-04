# Foreign vectors for the beyond-TA-Lib functions

The 36 functions of SPEC *Beyond TA-Lib* are anchored by hand-computed vectors only. This file is the
recipe for frozen vectors from foreign libraries. Nothing here has been run: fetching and building foreign
code needs a source review first (see the module's oracle policy), so it is a task for a session that may do that.

## Method

1. Fetch a pinned release of the library, review its sources, build offline.
2. Generate one deterministic series set (seeded PRNG, 500 bars of OHLCV, plus a series with a flat stretch and one with zeros).
3. Write the outputs as a Zig file of `[_]f64` rows beside `src/testdata/talib_vectors.zig`, replayed by a test in the ordinary lane.
4. Compare with a relative bound of 1e-12 after the lead; a differing lead is a finding.

## Which library covers what

| Source | Functions |
|---|---|
| tulipindicators (C) | ABS, ROUND, TRUNC, TODEG, TORAD, DECAY, EDECAY, CROSSANY, CROSSOVER, LAG, STDERR, VOLATILITY, VOSC, MSW (not ported) |
| pandas-ta (Python, `pip download` + review) | ZSCORE, SKEW, ENTROPY, MAD, UI, LOG_RETURN, PERCENT_RETURN, FWMA, PWMA, SINWMA, HWMA, SSF, SSF3, HILO, BIAS, BRAR, PGO, PSL, RVGI, PVOL, PVR, PDIST |
| none found | CHANDELIER (compare with the formula `HH(p) - mult * ATR(p)` using TA-Lib's ATR) |

## Deliberate differences (a mismatch here is expected, not a bug)

- ROUND: C `round`, ties away from zero; Python's `round` and tulip's `floor(x + 0.5)` differ on negative ties.
- ENTROPY: one window normalised to a distribution; pandas-ta normalises per bar and sums, so it does not match.
- HILO: the standard trailing form, `hilo` is defined from the first trigger; pandas-ta keeps the previous line and leaves NaN until a trigger.
- PGO: SMA(close) over the EMA of the true range; pandas-ta divides by the EMA of Wilder's ATR (smoothed twice).
- PSL: the lead is `p` (the first bar has no previous close); pandas-ta counts it as a down bar.
- MAD: median absolute deviation; pandas-ta's `mad` is the MEAN absolute deviation (our AVGDEV).
- STDERR and VOLATILITY use the population deviation (tulip's); pandas / pandas-ta use the sample one.
- VOSC: a zero slow average answers 0 (PVO's rule), tulip divides by zero.
- UI: pandas-ta's definition with the lookback `2 (p - 1)`.
- ZSCORE: ddof 1 as pandas-ta; ddof 0 is the population form (the `ddof` parameter).
