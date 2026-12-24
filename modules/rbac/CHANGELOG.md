# rbac — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **SECURITY:** user names (`assignRole`) and attribute names (`Attributes`) were hashed by std's unseeded Wyhash. A client that registers users, or whose token claims are copied into a request's attributes, could choose names that share one probe chain; both use `keyedhash` now. The four `Attributes` fields changed their type to `keyedhash.StringMap(Value)` (same method names). Role names stay with std's hash: they are the administrator's (documented at `addRole`).
- **2026-12-23** — BEHAVIOURAL: after `addStaticSoD(a, a)` the first assignment of `a`, and an edge making `a` a junior, are `ConflictingRole`; before, one assignment was accepted.
- **2026-12-23** — Fix: `removeRole`, `removePermission`, `removeStaticSoD` and `unassignRole` no longer read freed memory when an argument is a slice borrowed from the engine.
- **2026-12-23** — **BEHAVIOURAL:** static SoD constrains the hierarchy too, as Casbin's `sod` constraint does: `addHierarchy` returns `error.ConflictingRole` when the senior role already has a direct junior exclusive with the new one, and a policy text's `sod` records now apply before its `g2` records, so a file with such a pair of edges is refused. Roles a user only inherits still do not count (documented; INCITS 359 hierarchical SSD is stricter).
- **2026-12-22** — **BEHAVIOURAL:** `check` walks the role hierarchy iteratively, each role once (it was exponential on a ladder of diamonds and overflowed the stack on a very long chain); a hierarchy beyond a 4 KiB scratch buffer borrows from `gpa`, and a walk that cannot allocate denies. `abac` `in` over a list with no element comparable to the value is `error.TypeMismatch`, no longer `false`.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** killing tests for `policy.zig` from the 2026-11-25 delta mutation run.
- **2026-11-21** — **NEW: policy text and domains.** `rbac.Engine.loadPolicy` / `fromPolicy` / `savePolicy` read and write the policy as Casbin-style CSV (`p`, `g`, `g2`, `sod`, `r` records; comments, quoted fields; syntax checked before anything is applied, the line of an error in `rbac.PolicyDiag`; output sorted, load-then-save is a fixed point). `rbac.Domains` is one engine per tenant (Casbin's RBAC with domains): roles, permissions, hierarchy, SoD and assignments per domain, an unknown domain denies, `loadPolicy` / `savePolicy` take the domain field where Casbin puts it.
- **2026-11-16** — Opt-in wildcard permissions: `rbac.Engine.initWithMatch(gpa, .key_match)` (and `Engine.match`, `rbac.Match`) make `check` treat stored permissions as `keyMatch` patterns (`*` = any run of bytes incl. `/`); public `rbac.keyMatch`. Matching is O(pattern x text), no exponential backtracking. Default `init` is unchanged (exact strings).
- **2026-10-04** — Tests: first mutation run (55 mutants, 54 killed, 1 equivalent); 4 tests added
  (`eq`/`ne` kind mismatch, `in` with mixed-type list and non-list RHS, inclusive depth bound,
  `deny_overrides` with an Indeterminate rule next to a Permit). No source change.
- **2026-09-30** — `rbac.Engine` revoke/remove operations: `unassignRole`, `removePermission`,
  `removeHierarchy`, `removeStaticSoD` (return `error{UnknownRole}!bool`, `false` = nothing to
  remove) and `removeRole` (NIST `DeleteRole`: cascades over the role's permissions,
  assignments, hierarchy edges and SoD pairs). Storage moved from one arena to individually
  owned allocations that are freed on removal (no tombstones; churn-tested). `addPermission`,
  `addHierarchy` and `addStaticSoD` are now idempotent (a repeat used to append a duplicate);
  `Engine.arena` is replaced by `Engine.gpa`. Scope raised from mvp to core.
- **2026-08-06** — Security audit: no findings. Modeled on NIST RBAC core (INCITS
  359-2012) + XACML 3.0 (design refs, no external byte-level KAT applies to decision
  logic) (design reference, not a test anchor).
- **2026-07-21** — New module: authorization decision engine — NIST RBAC (hierarchical +
  static SoD, cycle-checked) and a depth-bounded ABAC condition-tree evaluator (typed
  builder, 10 operators) with XACML-style.
