// SPDX-License-Identifier: MIT

//! The long form of the tests. Several tests run a thinned grid by default;
//! `ZSTD_LONG=1 scripts/modtest zstd --fresh` runs every grid whole. `--fresh`
//! is needed: the environment is not part of the run step's cache key. The
//! long form takes about ten minutes, over the five a development job may run.

const std = @import("std");

pub fn on() bool {
    return std.testing.environ.getPosix("ZSTD_LONG") != null;
}
