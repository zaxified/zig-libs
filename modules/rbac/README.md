# rbac

Authorization **decision engine**: RBAC (role-based, NIST core + hierarchical) and ABAC
(attribute-based, a depth-bounded typed condition-tree evaluator with XACML-style combining
algorithms), sharing one `Decision{ result: permit|deny, reason }` result shape. Pure policy
logic — no crypto, no I/O, no storage: both models are built/loaded in memory by the
caller (the RBAC engine also reads and writes Casbin-style policy text, and `rbac.Domains` keeps one engine per tenant). Identity/authentication (is this token valid, who is this subject) is a different
module's job (see `jwt`, `aaa-gate`); `rbac` only answers "is this already-identified subject
authorized to do this."

- **Model after:** NIST RBAC core + hierarchical RBAC (INCITS 359-2012); XACML 3.0 combining
  algorithms for the ABAC half.
- **Platform:** any (pure in-memory logic, no OS calls). **Role:** util. **Concurrency:**
  reentrant — no shared global state; each `Engine`/`Policy`/`Attributes` is owned by its
  caller. `check` may borrow from the engine's allocator on a large role hierarchy, so concurrent
  checks need a thread-safe allocator.
- **Default-deny, structurally:** `rbac.Engine.check` denies an unknown user, an unassigned
  user, or a user whose roles don't cover the permission; `abac.evaluate` collapses
  "no rule matched" and "a rule errored" (missing attribute, type mismatch, depth-bound
  exceeded) into `Decision.deny` — the everyday entry point's *type* is the two-valued
  `Decision`, so default-deny isn't just documented, it's what callers actually branch on.

Provenance: clean-room implementation from the public NIST RBAC / XACML specs — no
third-party source ported or implementation consulted; public-spec implementations
need no NOTICE entry (CONVENTIONS.md §5), so the module has none.

## RBAC API

```zig
const rbac = @import("rbac").rbac;

const Permission = struct { action: []const u8, resource: []const u8 };
const Error = error{ OutOfMemory, UnknownRole, CyclicHierarchy, ConflictingRole };

var engine = rbac.Engine.init(allocator);
defer engine.deinit(); // frees everything the engine still owns

try engine.addRole("viewer");
try engine.addRole("editor");
try engine.addPermission("viewer", .{ .action = "read", .resource = "doc" });
try engine.addPermission("editor", .{ .action = "write", .resource = "doc" });

// senior inherits junior's permissions, transitively; rejects a cycle/self-edge.
try engine.addHierarchy("editor", "viewer");

// static separation-of-duty: no user is assigned both, and no role has both as direct juniors.
// Inherited roles do not count (see below).
try engine.addStaticSoD("payer", "approver");

try engine.assignRole("alice", "viewer");   // error.ConflictingRole on an SoD violation
                                              // error.UnknownRole if the role doesn't exist

const decision = engine.check("alice", "read", "doc"); // -> Decision
if (decision.isPermit()) { ... }

// Opt-in pattern permissions (Casbin keyMatch style): `*` matches any run of bytes, `/` included.
//   var pe = rbac.Engine.initWithMatch(allocator, .key_match);
//   try pe.addPermission("api", .{ .action = "read:*", .resource = "/api/*" });
// `rbac.keyMatch(pattern, text)` is the matcher (linear-ish, no exponential backtracking).
// The default `init` stays exact-string: `*` is then an ordinary byte.

// Revoke / remove (NIST DeassignUser / RevokePermission / DeleteRole). Absent relation ->
// `false` (no-op); unknown role -> error.UnknownRole. Removal frees memory (no tombstones).
_ = try engine.unassignRole("alice", "viewer");                          // error{UnknownRole}!bool
_ = try engine.removePermission("editor", .{ .action = "write", .resource = "doc" }); // error{UnknownRole}!bool
_ = try engine.removeHierarchy("editor", "viewer");                      // error{UnknownRole}!bool
_ = try engine.removeStaticSoD("payer", "approver");                     // error{UnknownRole}!bool
try engine.removeRole("editor"); // cascade: its permissions, assignments, hierarchy edges, SoD pairs
                                 // (error{UnknownRole}!void; inheritance is not bridged across it)
```

All strings passed to a mutating `Engine` method are duped into individually owned allocations
— callers never need to keep arguments alive past the call — and freed again when the item is
removed, so a long-lived engine's memory follows the live policy, not its change history. Every
`add*` is idempotent.

**Static separation of duty sees direct relations only.** `assignRole` refuses a role exclusive
with one the user is already assigned; `addHierarchy` refuses a junior exclusive with another
direct junior of that senior. A role the user merely inherits does not count: a user assigned a
senior role that inherits `payer`, and assigned `approver`, is accepted and has the permissions
of both. This follows Casbin's `sod` constraint. Hierarchical SSD of INCITS 359-2012 is stricter
(it constrains authorized roles, inherited ones included); if you need that, keep the two halves
of a pair out of the hierarchy. A pair declared after a conflicting assignment or edge does not
touch it, and `savePolicy` then writes a text that `loadPolicy` refuses (`ConflictingRole`).

## Policy text and tenants

```zig
// Casbin-style CSV: p, role, resource, action · g, user, role · g2, senior, junior · sod, a, b · r, role
var engine = try rbac.Engine.fromPolicy(gpa, .exact,
    \\p, editor, doc, write
    \\g, alice, editor
    \\g2, editor, viewer
, &diag);                       // diag.line names the line of an error; nothing is left behind on error
try engine.savePolicy(writer);  // sorted, so equal policies give equal text; load-then-save is a fixed point

// One engine per tenant; roles, permissions and assignments are all per domain.
var tenants = try rbac.Domains.fromPolicy(gpa, .exact, "p, admin, acme, /billing, read\ng, alice, admin, acme\n", null);
_ = tenants.check("acme", "alice", "read", "/billing");   // permit; any other domain denies
```

## ABAC API

```zig
const abac = @import("rbac").abac;

// attributes for one evaluation request
var attrs: abac.Attributes = .{};
defer attrs.deinit(allocator);
try attrs.put(allocator, .subject, "department", abac.str("eng"));
try attrs.put(allocator, .resource, "owner_dept", abac.str("eng"));
try attrs.put(allocator, .environment, "hour", abac.int(10));

// typed condition tree (no string DSL) — mirrors:
//   subject.department == resource.owner_dept AND environment.hour IN [9..17)
const cond = abac.andAll(&.{
    abac.eq(abac.attr(.subject, "department"), abac.of(abac.attr(.resource, "owner_dept"))),
    abac.ge(abac.attr(.environment, "hour"), abac.lit(abac.int(9))),
    abac.lt(abac.attr(.environment, "hour"), abac.lit(abac.int(17))),
});

const rules = [_]abac.Rule{
    .{ .id = "business-hours-same-dept", .effect = .permit, .condition = cond },
};
const policy: abac.Policy = .{
    .rules = &rules,
    .algorithm = .deny_overrides, // default; .permit_overrides also available
    .max_depth = abac.default_max_depth, // 32; bounds And/Or/Not recursion
};

const decision = abac.evaluate(policy, &attrs); // -> Decision (permit/deny, default-deny)
const detailed = abac.evaluateDetailed(policy, &attrs); // -> full XACML 4-valued RuleOutcome
```

Operators: `eq`/`ne` (type-checked, any `Value` kind), `lt`/`le`/`gt`/`ge` (int only),
`inList` (RHS must resolve to a `.list`), `andAll`/`orAny`/`not` for composition. `Value` =
`string | int | bool | list(Value)`. Evaluation is depth-bounded (`error.MaxDepthExceeded`
past `Policy.max_depth`) so an adversarially/accidentally deep tree cannot exhaust the stack.

## Verify

```sh
zig build test-rbac
zig build test-rbac -Doptimize=ReleaseFast
```

Self-constructed unit tests (`scripts/modtest rbac`) — see SPEC.md for why no external KAT applies to policy
logic, and for the design rationale behind the `deny_overrides` default and the
`evaluate`/`evaluateDetailed` split.
