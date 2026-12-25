// SPDX-License-Identifier: MIT

//! The long form of the tests. Several tests run a thinned grid in an
//! unoptimized build and the whole one in every other, which is what the full CI
//! runs. In Debug `ZSTD_LONG=1 scripts/modtest zstd --fresh` runs every grid whole. `--fresh`
//! is needed: the environment is not part of the run step's cache key. The
//! long form takes about ten minutes, over the five a development job may run.

pub fn on() bool {
    return @import("testkit").longForm("ZSTD_LONG");
}
