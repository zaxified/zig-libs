# Foreign vectors for the beyond-TA-Lib functions

The 36 functions of SPEC *Beyond TA-Lib* are anchored on two foreign libraries; their answers are frozen in
`src/testdata/tulip_vectors.zig` and `src/testdata/pandas_ta_vectors.zig` and replayed by `src/extra_oracle_test.zig`
in the ordinary lane. This file is how they were made and how to make them again. The libraries are used as oracles
only: nothing foreign is vendored, copied or linked into the module.

## The two oracles

| Library | Version | Functions |
|---|---|---|
| tulipindicators (C, LGPL-3.0) | 0.9.1, git tag `v0.9.1` = `94848e84047f396e472e09bc6bf547725ff07079` | ABS, ROUND, TRUNC, TODEG, TORAD, DECAY, EDECAY, CROSSOVER, CROSSANY, LAG, STDERR, VOLATILITY, VOSC |
| pandas-ta (Python, MIT) | 0.4.71b0 (PyPI wheel; its GitHub repository is gone), with numpy 2.5.5, pandas 3.1.2, Python 3.14 | ZSCORE, SKEW, ENTROPY, MAD, UI, LOG_RETURN, PERCENT_RETURN, FWMA, PWMA, SINWMA, HWMA, SSF, SSF3, HILO, BIAS, BRAR, PGO, PSL, RVGI, PVOL, PVR, PDIST, CHANDELIER (from bar 450) |
| TA-Lib's `atr` (the module's own, oracle-verified) | | CHANDELIER (formula test, no foreign library) |

Both were source-reviewed before they were built or run (no network, subprocess, eval, pickle or file IO in the
library code) and built offline.

- **tulip**: `gcc -std=c99 -O2` as its own Makefile (minus warnings), which is ISO mode and so `-ffp-contract=off`; the
  archive `libindicators.a` and `indicators.h` are all the driver needs, link with `-lm`.
- **pandas-ta** requires numba 0.61.2, which does not support Python 3.14. The environment carries a stub
  `numba/__init__.py` whose `njit` is the identity: pandas-ta only uses `@njit(cache=True)` (39 times, no `fastmath`),
  so the semantics are the plain Python ones, only slower. Always run the interpreter isolated (`python -I`).

## Regenerate

From the repository root; `$TULIP` is the directory holding `libindicators.a` and `indicators.h`, `$VENV` the
virtual environment of pandas-ta:

    cc -std=c99 -O2 -ffp-contract=off modules/indicators/tools/tulip_oracle.c -I$TULIP $TULIP/libindicators.a -lm -o tulip_oracle
    ./tulip_oracle modules/indicators/src/testdata/tulip_vectors.zig
    $VENV/bin/python -I modules/indicators/tools/pandas_ta_oracle.py modules/indicators/src/testdata/pandas_ta_vectors.zig
    zig fmt modules/indicators/src/testdata/tulip_vectors.zig modules/indicators/src/testdata/pandas_ta_vectors.zig

Both print the fingerprint of the input series (`ec29d342013b7202` today) and must agree; the test checks it too.
Run through the job queue like any build (`hw run`).

## Method

1. One deterministic series set from a splitmix64 generator written in both drivers (only `+ - *` and `floor`, so the
   bits are the same in C and Python): set 0 a 500-bar random walk OHLCV, set 1 the same with a flat stretch
   (bars 150..209, `o = h = l = c`, constant volume), set 2 with 40 zero-volume bars and 20 doji bars, set 3 a signed
   series (`c`, with exact halves, integers, ties against `o`) for the element-wise and crossing functions.
2. Each driver calls the library per record (function, parameters, set, input letters) and writes a Zig file of
   `[_]u64` bit patterns: the shared sets, then the records with the reference's `lead` (the first index with a value)
   and `from` (first index compared; later than `lead` only for CHANDELIER).
3. The test checks: our lookback equals `lead`, our lead is NaN, every value from `from` is within 1e-12 relative of the
   reference (plus 1e-15 of the column's largest magnitude), or, where the reference's own arithmetic leaves noise,
   within the scaled or looser bound of `boundOf` (the reasons are in SPEC *Remaining deviations from the references*).
   A NaN of the reference needs a NaN; an infinity of the reference is an undefined case and is not compared (VOSC
   with a zero slow average also accepts 0).

## Known quirks of the references (why some records are left out or looser)

- pandas-ta `non_zero_range` adds `epsilon` to every element of a difference series that contains a zero: BRAR, RVGI,
  PGO and PDIST are replayed on the random-walk set only.
- pandas-ta `ssf` (default branch) evaluates `cos(180 * ratio)` and uses `pi = 3.14159`, `sqrt2 = 1.414`; the vectors use
  `everget=True` with exact constants. `ssf3` takes `sqrt3` = 1.738 (Ehlers').
- pandas-ta `chandelier_exit` seeds its ATR with the mean of the first `p` true ranges (bar 0 included).
- tulip `stderr` and `volatility` keep running sums, so the flat set is left out; tulip `lag` with period 0 is accepted
  there and refused here.
- pandas rolling mean / variance / skew use running sums; flat windows are NaN here and noise there, so set 1 holds only
  the windows where both are NaN.
