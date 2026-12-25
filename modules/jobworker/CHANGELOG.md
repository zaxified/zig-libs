# jobworker — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — New module: the worker runtime over `jobqueue`. Handlers by job type on `std.Io` tasks, caps for
  the worker, a type and a partition, strict or weighted order, time limit and cancel of one job, cron entries with a
  rule for missed and overlapping runs, compaction of the store, graceful shutdown; `Engine` is the same logic for a
  caller with a loop of its own. Checked by a model test with random failures and crashes.
