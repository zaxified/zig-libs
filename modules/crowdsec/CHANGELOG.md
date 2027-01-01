# `crowdsec` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — New module: a server's connection to the CrowdSec daemon beside it. `Bouncer` keeps the daemon's verdicts
  in memory and refuses at accept (`http.Server`, and a line each for `http3`, `quicio`, `ssh`), `Guard` refuses requests
  behind a proxy, `Signals` sends alerts about proved addresses, `Events` sends log lines to the daemon's HTTP data
  source. Verified against a live CrowdSec v1.8.3 (`zig build live-crowdsec`).
