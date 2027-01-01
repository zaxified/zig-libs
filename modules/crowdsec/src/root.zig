// SPDX-License-Identifier: MIT

//! crowdsec: what a CrowdSec installation knows, asked by a server when somebody comes, and what the server saw, told to
//! it. Talks to a local daemon (its "LAPI") and to nobody else.
//!
//! - `Bouncer` keeps the daemon's verdicts in memory and answers `refuses(ip)`, with hooks for `http.Server` and
//!   `router`; `http3`, `quicio` and `ssh` ask it in a line of their own.
//! - `Signals` sends alerts about what an access log does not show.
//! - `Events` sends log lines to the daemon's HTTP data source, for its own scenarios to judge.
//! - `Decisions` is the set of verdicts alone: addresses and prefixes with an end, for many readers and one writer.
//!
//! The daemon's data about addresses are under terms that forbid handing them on (README, "Terms"). This module keeps
//! them in memory for its own answers and has no way to write them out.

const std = @import("std");

pub const meta = .{
    .doc = "CrowdSec: verdicts of a local daemon at accept, alerts and log lines back to it",
    .platform_note = "posix",
    .targets = .{.linux64},
    .platform = .posix, // the default clock uses the posix clock_gettime form
    .role = .client,
    .concurrency = .threadsafe,
    .model_after = "crowdsecurity/go-cs-bouncer (stream bouncer) + cs-firewall-bouncer (usage metrics)",
    .deps = .{ "http", "router", "netaddr", "clock", "keyedhash" },
};

const bouncer_lib = @import("bouncer.zig");
const decisions_lib = @import("decisions.zig");
const events_lib = @import("events.zig");
const lapi = @import("lapi.zig");
const signals_lib = @import("signals.zig");

pub const Bouncer = bouncer_lib.Bouncer;
pub const BouncerOptions = bouncer_lib.Options;
pub const BouncerStats = bouncer_lib.Stats;
pub const Guard = bouncer_lib.Guard;
pub const Next = bouncer_lib.Next;
pub const Event = bouncer_lib.Event;
pub const Pulled = bouncer_lib.Pulled;

pub const Decisions = decisions_lib.Decisions;
pub const Decision = decisions_lib.Decision;
pub const Verdict = decisions_lib.Verdict;
pub const Kind = decisions_lib.Kind;

pub const Signals = signals_lib.Signals;
pub const SignalsOptions = signals_lib.Options;
pub const SignalsStats = signals_lib.Stats;
pub const Signal = signals_lib.Signal;
pub const Proof = signals_lib.Proof;
pub const Reported = signals_lib.Reported;

pub const Events = events_lib.Events;
pub const EventsOptions = events_lib.Options;

/// Of a request to the daemon.
pub const Error = lapi.Error;

test {
    _ = bouncer_lib;
    _ = decisions_lib;
    _ = events_lib;
    _ = lapi;
    _ = signals_lib;
    _ = @import("stream.zig");
    _ = @import("lapi_test.zig");
    _ = @import("fuzz_test.zig");
}
