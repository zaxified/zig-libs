# abuseguard — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — **BEHAVIOURAL (security), ADDITIVE:** `Guard.middleware()` answers `403 Forbidden` to a request
  whose client is banned (its key or a `banPrefix` range) or greylisted, before the rest of the chain runs; the
  refusal is no strike. Before, a ban or greylist was asked only at accept, of the socket's peer: behind a proxy
  (`middleware_key = .forwarded_ip_trusted` / `.forwarded_ip`, or a PROXY header) every connection is the
  proxy's, so a client's strikes reached a ban that nothing enforced, and a client that connected itself kept a
  connection it had open when it was greylisted. New: `Guard.refuses(ip) ?AdmitVerdict` (the question itself:
  `.banned`, `.greylisted` or null; no entry made, `allow` members never refused) and `Guard.refusedRequests()`.
  In a dry run the request is served and reported as `dry_run_reject`. **For callers:** a handler behind the
  middleware no longer sees requests of banned or greylisted clients; `default_deny` and the connection caps are
  not asked per request.
- **2026-12-31** — **Fix, SECURITY:** the entry of a key with nothing to remember (no ban, no offense, no greylist, no strike left) is dropped when its last connection closes. It stayed, as the most recent idle entry, in front of every older entry that does hold something; the sweep on insert stops at the first such entry, so the leftovers were never swept, and a store full of them evicted the oldest offender: one connection from each of `max_tracked_ips` (4096) other addresses, or /64s of one IPv6 allocation, made the store forget a greylist and its offense count. `trackedCount()` is smaller by those entries; a key that holds a strike or a verdict keeps its entry over the close, as before.
- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** a panic sweep of the keyed peer store: calls in any order, any options,
  allocations that fail.
- **2026-12-26** — **SECURITY, fix, ADDITIVE:** the peer store hashed addresses with std's Wyhash under seed 0, so a peer with many addresses could make them collide and every new one walk them all, under the spinlock. It is keyed SipHash now (`keyedhash`, new dependency). New `Options.hash_key` (`?keyedhash.Key`): pass `keyedhash.Key.random(io)`; null draws one from addresses.
- **2026-12-26** — **SECURITY, fix:** the peer store grew slower without limit under churn: `std.HashMap` leaves a tombstone for every removed key and never rehashes, so in time each lookup that found nothing walked the whole table under its spinlock, and a stranger can cause it by connecting from changing addresses. It is an array hash map with `swapRemove` now, which leaves nothing behind. No API or behaviour change.
- **2026-11-15** — **Added:** `Options.per_ip_cap_exempt: []const netaddr.Prefix = &.{}` — members skip only the `max_conns_per_ip` check (a trusted reverse proxy carrying every client); they stay counted against `max_conns_total` and bans/greylists/strikes still apply to them. Borrowed slice, linear scan, matched like `allow`. Consumer request 2026-11-15. Tests: an exempt peer opens past the cap while a stranger is refused, the global cap still sheds the exempt peer, closes release its slots, the exempt peer can still be banned; default empty.
- **2026-11-12** — **TEST:** second whole-module mutation run over the production code of `root.zig` after the no-panic sweep, the `clock` move and Zig 0.17.1 (455 schemata mutants incl. every `clock.now()` read at 0 and at maxInt, each guard of admit/close/reconcile/record/ban/unban/unbanAll/greylist/prefix bans/snapshot/restore/store internals/parser/hooks/middleware): 440 killed (25 by timeout, 5 by abort), 15 equivalent (invariant arguments), 0 undecided. Two new tests for the survivors: `restore` of a greylist onto a store full of live connections answers `StoreFull` (as a ban does), and the middleware's 4xx range is 400..499 (a 399 never strikes). No finding.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private monotonic OS read behind `Clock.monotonic` (duplicate-code pass) is replaced by the `clock` module: `Clock` is now `clock.Clock` (same fields, `.monotonic`, `now()`; additionally `.coarse` and `since()`). A failed read still gives 0; a negative timespec field now maps to 0 instead of tripping `@intCast`. New dependency: `clock`.
- **2026-11-07** — **API change:** `Guard.init` returns `InitError!Guard` (`error.InvalidOptions`) instead of panicking on an `Options` outside its documented range (no consumer-reachable panic, owner rule 2026-10-28; found by the whole-module mutation run, whose child-process panic test became an `expectError` test). Callers add `try`.
- **2026-11-07** — **TEST:** whole-module mutation run over the production code (377 schemata mutants: every guard of admit/close/reconcile/record/ban/unban/unbanAll/greylist/prefix bans/snapshot/restore/store internals/parser/hooks/middleware): 362 killed, 15 equivalent (invariant arguments, no consumer-visible change). 13 new tests: `init`'s nine panics and their boundaries (re-running the test binary as a child, a panic is not observable in-process), the documented `Options` defaults, `Clock.monotonic` units, an older clock reading than an entry's marks (expired greylist stays expired, no overflow in the strike drain), a failing `map.put` freeing its entry, `snapshot` group order, `restore` rejecting a prefix longer than its family and settling a restored ban onto the banned list, offense/TTL-growth saturation and the TTL loop never running by the offense count, a 400 striking, a handler error propagating unstruck, rightmost of three XFF elements, `total_cap`/`store_full` rejecting at the hook, an underscore in a snapshot millisecond count. No finding.
- **2026-11-05** — **Added:** `Options.default_deny` (ipfilter `BlockByDefault`): only `allow` members are admitted, every other peer gets the new verdict `.not_allowed` before any entry is made; caps still apply to members; dry run reports it. Grade-probe core gap. ⚠ **API:** new `AdmitVerdict.not_allowed` -- an exhaustive switch over `AdmitVerdict` needs an arm (the web-server consumer `src/gate.zig:332` at its next repin).
- **2026-11-05** — **TEST:** delta audit of `forwarded_ip_trusted`: a `.set` trust list (not just `.loopback`), `.none`, a malformed hop, `X-Real-IP` and a v4-mapped proxy peer, each through the middleware.
- **2026-11-05** — **ADDED:** `MiddlewareKey.forwarded_ip_trusted`, through `ratelimit.clientIp`: forwarding headers count only from a trusted peer. `MiddlewareKey` is now a union; `.peer_ip` and `.forwarded_ip` are spelled as before, an exhaustive `switch` over it needs the new arm. `.forwarded_ip` still believes the header from any peer, so a direct client can strike arbitrary IPs. New dependency: `ratelimit`.
- **2026-10-28** — **Fix (no-panic sweep):** `admit` answers `.per_ip_cap` at `maxInt(u32)` live connections of one key — with `max_conns_per_ip = null` a `reconcile(ip, maxInt(u32))` followed by `admit` overflowed the counter (wrapped to 0 in ReleaseFast); the `http.Server` hooks panic with a message when wired without their context (was a null unwrap, UB in ReleaseFast).

- **2026-10-23** — **BREAKING:** `Guard.ban` and `Guard.greylist` return `error{StoreFull}!void` — a key the full store cannot track used to lose the ban silently. Fixed: eviction at capacity is O(1) (three LRU lists: idle, idle banned, live) — it walked every live and banned entry under the lock; an overfull `restore` keeps the most recently touched bans (records applied last to first); `init` checks its `Options` in every build mode (`@panic`, were debug-only asserts). Behavioural: closing a key's last connection counts as a touch for the LRU; `snapshot` lists ranges, then idle banned keys, live keys, other idle keys. Grade 1 (lead vs nginx `limit_conn`, `tools/nginx_probe`).


- **2026-10-18** — Ported to Zig 0.17.0. model-fuzz reach loop uses `@typeInfo(..).field_names` (`std.meta.fields` is gone). No behaviour change.

- **2026-10-11** — Added (scope core → parity; fail2ban / nginx `limit_conn` parity pass): `Options.greylist_ttl_growth` / `greylist_ttl_max_ms` (fail2ban `bantime.increment` / `bantime.maxtime`: the n-th offense greylists for `ttl * growth^(n-1)`, capped; default 1 = unchanged); `Options.on_event` + `Event` / `EventHook` (fail2ban actions: `banned`, `greylisted`, `unbanned`, `evicted`, `prefix_banned`, `prefix_unbanned`, `all_cleared`, `dry_run_reject`, delivered after the lock is released); `Guard.unbanAll` (`fail2ban-client unban --all`); `Options.dry_run` (nginx `limit_conn_dry_run`: admit and count what would be refused, report it as an event). `AdmitVerdict` unchanged. The model-fuzz now also checks the exact event stream, growth, dry run and `unbanAll`.

- **2026-10-11** — Fix (stricter): `record` restarts the strike-drain interval at the strike when the previous balance had drained out completely. It used to keep the idle time's sub-interval remainder, so a strike after a long idle could drain up to one `strike_decay_ms` early and an offense could be missed (the code comment already said it should not). Two regression tests; the model-fuzz reference updated to match.

- **2026-10-11** — tests: model-fuzz against a naive ordered-array reference model (300 seeded random sequences over admit/close/record/ban/greylist/prefix bans/reconcile with an injected clock; per-step verdict and state checks incl. LRU eviction and sweep, snapshot multiset, text and restore round trips; reach classes enforced). No API or behaviour change.

- **2026-10-10** — Card Performance `n/a` with the reason (no timeable reference implementation). Docs only.

- **2026-10-04** — Added (survey 2026-09-30 backlog): `Options.allow` (fail2ban
  `ignoreip` allowlist of `netaddr.Prefix`; exempts from every reputation verdict and from
  `record`/auto-strike, caps still apply); `Options.ipv6_key_bits` / `ipv4_key_bits`
  (reputation keyed per masked prefix); `banPrefix` / `unbanPrefix` +
  `Options.max_prefix_bans` (range bans, new error `TooManyPrefixBans`); `BanRecord`,
  `Guard.snapshot` / `Guard.restore`, `writeSnapshot`, `parseSnapshotLine` (persist bans
  across a restart, text lines `ban` / `range` / `greylist`; a file written under other key
  widths still restores; strikes and offenses are not kept).
  ⚠ BEHAVIOUR CHANGE: `ipv6_key_bits` defaults to **64**, so IPv6 clients are keyed per /64
  (one subscriber, RFC 6177) instead of per address: `max_conns_per_ip`, strikes, bans and
  greylists are now shared by every address in a /64. Set `ipv6_key_bits = 128` for the old
  behaviour.

- **2026-09-29** — Added: `Options.on_store_full` (`.reject` default, `.admit_untracked`).
  The fail-closed store was itself a lockout: 4096 addresses each holding one idle
  connection filled the default store and every NEW address got `store_full` while the
  holders were served (measured from the web-server consumer). `.admit_untracked` admits such an address with
  no entry — new verdict `.admitted_untracked`, released by `connClosedUntracked` (or by
  `connClosed`, which falls back to it when the address holds no live slot) — and still
  counts it in `total_conns`, so `max_conns_total` bounds it. `untrackedConns()` reports
  them. ⚠ `AdmitVerdict` has a new member: an exhaustive `switch` on it must add it.

- **2026-08-25** — Fixed: `ban_threshold` was unreachable in every configuration that
  decays strikes. The drain was continuous, so three unit strikes arriving in the same
  microsecond summed to 2.99997 and a threshold of 3 needed a *fourth* strike — for any
  non-zero `strike_decay_ms`, which is every default. Strikes now drain in whole units,
  as the option always documented ("one strike drains per this interval"), and the drain
  mark advances by what actually drained so a client striking just inside the interval
  still drains. Found by a consumer whose gate never greylisted; the module's own
  threshold tests all set `strike_decay_ms = 0` "to keep the arithmetic exact", which is
  exactly the region where it was wrong.

- **2026-07-19** — Security audit: one finding fixed, two documented as accepted (not
  defects) — part of the collection-wide audit. Modeled on nginx `limit_conn`
  (concurrent-conn caps, zone semantics) + fail2ban (strike→ban escalation) (design
  reference, not a test anchor).
- **2026-07-02** — New module: Per-IP + global connection caps, ban/greylist, strike→ban
  (accept-time).
