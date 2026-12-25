# jinja

A Jinja2-compatible template engine in pure Zig. It takes a template string and
a context value and produces bytes: `{{ expression }}` output, `{# comments #}`,
`{% if %}` / `{% for %}` / `{% set %}` / `{% filter %}` / `{% with %}` /
`{% do %}` / `{% raw %}` statements, template composition (`{% extends %}` +
`{% block %}` with `super()`, `scoped` and `required`; `{% include %}`;
`{% import %}` / `{% from … import … %}`; `{% macro %}` and `{% call %}` /
`caller()`), the full Jinja expression grammar (chained comparisons, conditional
expressions, slices, list/dict literals, filters, tests and method calls), the
built-in filters and tests listed below, the complete `loop` object including
`{% for … recursive %}`, `namespace()`, and every whitespace control the
reference implementation has. Semantics follow Python, not C: `/` always yields a float, `//` and `%`
floor (`-7 % 2 == 1`), `round` is banker's rounding of the value's exact binary
magnitude, and values print with CPython's `repr` — `True`, `None`, `1.0`,
`['a', 1]`, `('a', 1)`, `{'a': 1}`. It is built for generating configuration
(device configs, unit files, manifests), so the two decisions that quietly
corrupt such output — what happens to an undefined variable, and whether output
is HTML-escaped — are explicit options rather than defaults you discover in
production.

Anything the reference has that this does not — i18n (`{% trans %}`), the
`attr` filter — is a **compile error naming the tag or name**, never a
silent no-op. `SPEC.md` §6 lists every one.

Provenance: clean-room from the Jinja2 documentation (the template-designer
and API docs at jinja.palletsprojects.com) plus the observable behaviour of the
installed reference implementation. NO Jinja2 (or MarkupSafe) source was read or
ported. Python Jinja2 3.1.6 is used only as a byte-exact black-box test ORACLE,
run in a subprocess by `tools/interop.zig` and never by the module (`SPEC.md`
Verification) — the root `NOTICE` §0 relationship, needing no attribution — and is
recorded here because the module's behaviour, operator precedence, filter/test
vocabulary and API shape are deliberately modelled on it
(pallets/jinja, **BSD-3-Clause**; pallets/markupsafe, **BSD-3-Clause** —
behaviour only, no source copied). The Python language semantics reproduced
along the way (floored `//`/`%`, `repr` forms, banker's rounding) are facts of a
published language specification, not of any implementation. This is a
provenance record and carries no condition beyond zig-libs' MIT license. Test
data: `tools/reference.py` is this repo's own script
(`SPDX-License-Identifier: MIT`) — it merely invokes Jinja2, and none of
Jinja2's source is reproduced in it — and `src/testdata/golden.json` is that
script's output, so both are our own work. The module itself ships no Python and
spawns none: the driver lives in `tools/`, outside the module, and only
`zig build interop-jinja` runs it.

## Import

```zig
// build.zig
exe.root_module.addImport("jinja", zig_libs.module("jinja"));
```

## Use

```zig
const std = @import("std");
const jinja = @import("jinja");

var env = try jinja.Environment.init(gpa, .{
    .trim_blocks = true,
    .lstrip_blocks = true,
});
defer env.deinit();

var tmpl = try env.compile(
    \\hostname {{ host }}
    \\!
    \\{% for i in interfaces %}
    \\interface {{ i.name }}
    \\ ip address {{ i.address }} {{ i.mask }}
    \\ {{ 'shutdown' if i.shutdown else 'no shutdown' }}
    \\!
    \\{% endfor %}
, null);
defer tmpl.deinit();

var arena: std.heap.ArenaAllocator = .init(gpa);
defer arena.deinit();
const ctx = try jinja.valueFrom(arena.allocator(), .{
    .host = "sw1",
    .interfaces = [_]struct {
        name: []const u8,
        address: []const u8,
        mask: []const u8,
        shutdown: bool,
    }{
        .{ .name = "Gi0/1", .address = "10.0.0.1", .mask = "255.255.255.0", .shutdown = false },
    },
});

const out = try tmpl.render(gpa, ctx, null);
defer gpa.free(out);
```

`Environment` owns the filter/test registries and the syntax options, and must
outlive every `Template` compiled from it. A `Template` is immutable once
compiled: it can be rendered any number of times, from any number of threads
(each render takes its own scratch arena). `renderTo` writes into a
caller-supplied `*std.Io.Writer` instead of allocating a buffer, and
`jinja.renderAlloc(gpa, src, ctx, opts, diag)` is the one-shot form.

## The context

A context is a `jinja.Value`. Three ways to build one, none of which requires a
second value type in your program:

```zig
// 1. Zig data, reflected at comptime. Structs become ORDERED maps in field
//    order, `[]const u8` is a string, slices/arrays are lists, `?T` is None
//    when null, enums are their tag name.
const ctx = try jinja.valueFrom(arena, .{ .name = "eth0", .vlans = [_]u16{ 10, 20 } });

// 2. std.json.Value — std only, so no module dependency.
const parsed = try std.json.parseFromSlice(std.json.Value, arena, text, .{});
const ctx = try jinja.valueFromJson(arena, parsed.value);

// 3. Hand-built, when you want exact control (including markup-safe strings).
const ctx: jinja.Value = .{ .map = .{ .pairs = &.{
    .{ .key = jinja.Value.str("name"), .value = jinja.Value.str("eth0") },
} } };
```

Maps are **ordered pair slices**, so the order you supply keys in is the order
`{% for k in d %}` walks them and `{{ d }}` prints them.

### Using it with the `yaml` module

`jinja` takes no value-model dependency (see `SPEC.md` §2); its dependencies are
`unitext`, for Unicode case mapping, and `jsontext`, for the `tojson` string writer. A context
from `modules/yaml` is a twenty-line conversion, and ordering survives it
because both sides keep mappings as ordered pairs:

```zig
fn fromYaml(arena: std.mem.Allocator, v: yaml.Value) !jinja.Value {
    return switch (v) {
        .null => .none,
        .bool => |b| .{ .boolean = b },
        .int => |i| .{ .integer = i },
        .float => |f| .{ .float = f },
        .string => |s| jinja.Value.str(s),
        .sequence => |seq| blk: {
            const items = try arena.alloc(jinja.Value, seq.len);
            for (seq, 0..) |e, i| items[i] = try fromYaml(arena, e);
            break :blk .{ .list = items };
        },
        .mapping => |m| blk: {
            const pairs = try arena.alloc(jinja.Pair, m.len);
            for (m, 0..) |p, i| pairs[i] = .{
                .key = try fromYaml(arena, p.key),
                .value = try fromYaml(arena, p.value),
            };
            break :blk .{ .map = .{ .pairs = pairs } };
        },
    };
}
```

## Options

| Option | Default | Meaning |
|---|---|---|
| `undefined_policy` | **`.strict`** | `.strict`: any *use* of a missing variable is an error. `.lenient`: the reference implementation's default `Undefined` — renders empty, is falsey, iterates empty, but errors on attribute access and arithmetic. |
| `autoescape` | `false` | HTML-escape every rendered value that is not marked safe. |
| `trim_blocks` | `false` | Drop the first newline after a statement or comment tag. |
| `lstrip_blocks` | `false` | Strip leading whitespace from line start to a statement or comment tag. |
| `keep_trailing_newline` | `false` | Keep the template's final newline. |
| `max_output_bytes` | 64 MiB | Ceiling on rendered output; a runaway loop fails loudly. |
| `max_template_depth` | 32 | Combined `{% extends %}`/`{% include %}`/`{% import %}` nesting bound. |
| `max_call_depth` | 64 | Macro, `{% call %}` and `loop()` recursion bound. |
| `max_templates` | 256 | Distinct templates one render may load. |
| `max_nesting_depth` | 256 | How deep one template's syntax may nest — brackets, `not`/unary chains, `else` arms, each link of a `1+1+1`/`x\|f\|g`/`a.b.c` chain, each nested block body, each `{% elif %}`. Refused at compile time as `error.TooDeep`, which also bounds the recursive evaluator. Bounds the **syntax** tree only; `value.max_value_depth` (256) bounds how deep a *value* may be walked. |
| `max_steps` | null | Work one render may do (statements, expressions, loop iterations, items filters and operators walk, 64 bytes of text each one step); `Diagnostic.steps` reads it back. `error.StepBudgetExceeded`, which the template cannot catch. Set it for templates you did not write: the other caps bound memory, not time (SPEC §6.4). |
| `max_render_bytes` | 256 MiB | Total scratch one render may take. The depth caps bound depth and the `value.zig` caps bound one operation; neither bounds total work, and a macro fan-out well inside `max_call_depth` took 3.8 GB while emitting nothing. `error.RenderBudgetExceeded`. |

**The `.strict` default inverts the reference implementation's.** That is
deliberate and is the module's one behavioural divergence in the default path:
for configuration output, an empty string where an IP address belonged is worse
than a failed render. Pass `.undefined_policy = .lenient` to get the reference's
behaviour on attribute access and arithmetic; a few operations still refuse an
undefined value under both policies (`~`, `|length`), which SPEC's divergence
table names. `x is defined`, `x is undefined` and `x|default(…)` keep
working under both policies.

Autoescaping is off unless you ask for it, and there is no guessing from a file
extension. With it on, `|safe` marks a string as
markup, `|escape` produces markup, and markup propagates through `~`, `+`,
`|join` and the case-changing filters exactly as markupsafe's `Markup` does. A
filter *argument* spliced into a markup result is escaped first, so `|safe` is
the only thing that puts context data in the output raw — with one inherited
exception, `|indent` with a string width, which the reference splices raw too
(SPEC §5).

## Composition

Everything that needs a second template needs a **loader** — without one, every
composition tag is `error.NoLoader` rather than a quiet nothing:

```zig
var map: jinja.MapLoader = .{ .entries = &.{
    .{ .name = "base",   .source = @embedFile("templates/base.j2") },
    .{ .name = "macros", .source = @embedFile("templates/macros.j2") },
} };
var env = try jinja.Environment.initWithLoader(gpa, .{}, map.loader());
```

```jinja
{% extends 'base' %}
{% import 'macros' as m %}
{% block interfaces %}
{% for i in interfaces %}{{ m.iface(i.name, i.addr, i.mask) }}{% endfor %}
{% endblock %}
{% block routing %}{{ super() }}
ip routing
{% endblock %}
```

Supported in full: multi-level `{% extends %}` chains with a computed
(non-literal) parent name, `{% block %}` with `super()`, nesting, `scoped` and
`required`, `{{ self.blockname() }}`, `{% include %}` with `ignore missing`,
`with`/`without context` and a list of candidates, `{% import %}` and
`{% from … import … as … %}`, `{% macro %}` with defaults, `varargs`, `kwargs`
and the `name`/`arguments`/`catch_varargs`/`catch_kwargs`/`caller` introspection
attributes, and `{% call(args) %}` / `caller()`.

Four behaviours are worth knowing because guessing them wrong is easy — all four
are pinned against the reference:

- **`{% include %}` defaults to *with* context; `{% import %}` defaults to
  *without*.** An included template sees everything currently in scope,
  including loop variables; an imported one sees nothing at all — not even the
  render context — unless you write `with context`.
- **`import … with context` is a snapshot, not a live view.** A `{% set %}`
  *after* the import is not visible to the imported macros.
- **A block does not see the loop it sits in.** `{% block x %}` inside a
  `{% for %}` renders with the loop variable *undefined*; `{% block x scoped %}`
  is the opt-in.
- **A child template's top-level code still runs.** After `{% extends %}` its
  text and `{{ … }}` print nothing, but a `{% set %}` is visible to every
  block, also one that takes the text of a macro or of `{% set x %}…{% endset %}`.
  What stands before `{% extends %}` prints, as in Jinja2.

## Loaders

```zig
pub const Loader = struct {
    ctx: *const anyopaque,
    /// Source for `name` from `arena`, or null when there is no such template.
    load: *const fn (ctx: *const anyopaque, arena, name: []const u8) LoaderError!?[]const u8,
};
```

`null` means "absent" and drives `ignore missing` and the candidate-list form;
an error means "the loader refused or failed". Two are shipped:

- **`MapLoader`** — a slice of `{ name, source }`, which can be a comptime
  constant. The natural choice for `@embedFile`d template sets and for tests.
- **`DirLoader`** — a directory, and **contained within it**. Name validation
  refuses absolute paths, `..`, `.`, backslashes, NULs and empty components;
  then the path is walked one component at a time with `follow_symlinks = false`
  on every open, so no symlink anywhere along it is traversed and no re-resolved
  string is ever handed back to the kernel. `resolve_beneath` is requested too,
  where the platform has it. See `SPEC.md` §10 for the guarantee, the two
  deliberate strictnesses, and the one thing it does not promise.

```zig
var dl: jinja.DirLoader = .{
    .io = io,
    .root = try std.Io.Dir.cwd().openDir(io, "templates", .{}),
    .options = .{ .suffix = ".j2", .max_bytes = 1 << 20 },
};
var env = try jinja.Environment.initWithLoader(gpa, .{}, dl.loader());
```

A caller's own loader is just a `Loader` — reuse `jinja.checkTemplateName` if it
touches a filesystem.

Cycles and runaway expansion are bounded structurally, not by hoping: an
inheritance cycle is caught by *name* while the chain is built, and include /
import nesting, macro recursion and `loop()` recursion each hit a depth cap.
`SPEC.md` §10 names the tests that fire the bombs.

## Whitespace control

`{%-`/`-%}`, `{{-`/`-}}` and `{#-`/`-#}` strip all whitespace on that side;
`{%+`/`+%}` disables `trim_blocks`/`lstrip_blocks` for that one side. A `-`
always wins over the environment options.

```jinja
interface {{ i }}
{%- for v in vlans %}
 vlan {{ v }}
{%- endfor %}
```

## Filters

Every filter resolves at **compile time** when the template names one directly: a
template naming a filter that is not here fails `env.compile`, with a
diagnostic. The exception is a filter or test named by a *string argument* to
`map`, `select`, `reject`, `selectattr` or `rejectattr` — `{{ xs|map('nope') }}`
is resolved during the render, as it is in the reference, and surfaces as
`error.BadArgument`.

| | | | |
|---|---|---|---|
| `abs` | `batch` | `capitalize` | `center` |
| `count` | `d` | `default` | `dictsort` |
| `e` | `escape` | `filesizeformat` | `first` |
| `float` | `forceescape` | `format` | `groupby` |
| `indent` | `int` | `items` | `join` |
| `last` | `length` | `list` | `lower` |
| `map` | `max` | `min` | `reject` |
| `rejectattr` | `replace` | `reverse` | `round` |
| `safe` | `select` | `selectattr` | `slice` |
| `sort` | `string` | `striptags` | `sum` |
| `title` | `tojson` | `trim` | `truncate` |
| `unique` | `upper` | `urlencode` | `wordcount` |
| `wordwrap` | `xmlattr` | | |

Keyword arguments work as in the reference (`sort(reverse=true,
attribute='n')`, `join(', ', attribute='name')`, `default('x', true)`,
`round(2, 'ceil')`, `map(attribute='n', default=0)`, `tojson(2)`). `sort`,
`min`, `max`, `unique` and `dictsort` are case-**insensitive** by default, as
there.

`pprint`, `urlize` and `random` are byte-identical with the reference (`random` draws from a
PRNG seeded by `Options.random_seed`, as does `lipsum`). The filter not implemented — `attr` — and why is listed in
`SPEC.md` §6; `SPEC.md` §6.1 compares the whole builtin set with Jinja2 3.1.
`upper`, `lower`, `capitalize` and `title` use full Unicode case mapping.

### Registering your own

```zig
try env.addFilter("netmask", struct {
    fn f(ctx: *jinja.FilterCtx, input: jinja.Value, args: jinja.FilterArgs) jinja.FilterError!jinja.Value {
        _ = args;
        const bits = switch (input) { .integer => |i| i, else => return error.TypeMismatch };
        // ctx.arena is the render arena; ctx.toStr(v) honours the undefined policy.
        const s = try std.fmt.allocPrint(ctx.arena, "/{d}", .{bits});
        return jinja.Value.str(s);
    }
}.f);
```

`env.addTest` takes the same shape returning `bool`. Register before compiling —
name resolution happens at compile time.

### Host functions

A template can call a Zig function: `env.addFunction("lookup", fnPtr, &state)` makes
`{{ lookup('eth0', mtu=9000) }}` work (the role of Jinja2's `env.globals`), and
`jinja.functionValue(&f)` puts one into the context (`{{ obj.f(1) }}`, `{{ fs[0]() }}`,
`{% call f() %}…{% endcall %}` hands the body over as `caller`).

```zig
fn lookup(user: ?*anyopaque, ctx: *jinja.FilterCtx, args: jinja.FilterArgs) jinja.FilterError!jinja.Value {
    const table: *const Table = @ptrCast(@alignCast(user.?));
    try args.expect(1, 1); // BadArgument otherwise, reported with the template line
    const name = switch (args.pos[0]) { .string => |s| s.bytes, else => return error.BadArgument };
    const v = table.find(name) orelse return ctx.failWith(error.HostFailed, "no such interface: {s}", .{name});
    return jinja.Value.str(try ctx.arena.dupe(u8, v)); // unsafe text: autoescape applies; Value.markup(...) opts out
}
```

Order of names, escaping, errors and the bounds (`Options.max_host_calls` counts calls, it does not
bound the time inside one) are in `SPEC.md` §6.3; `ctx.call(value, args)` lets a function call a macro it
was handed.

## Tests

`boolean` · `callable` · `defined` · `divisibleby` · `eq` · `equalto` · `escaped` · `even` ·
`false` · `filter` · `float` · `ge` · `greaterthan` · `gt` · `in` · `integer` ·
`iterable` · `le` · `lessthan` · `lower` · `lt` · `mapping` · `ne` · `none` ·
`number` · `odd` · `sameas` · `sequence` · `string` · `test` · `true` · `undefined` · `upper`

Both call forms work: `x is divisibleby(3)` and `x is divisibleby 3`, and
`is not` negates. `filter` / `test` (`'upper' is filter`) ask the environment,
custom registrations included. The symbolic spellings `==` `!=` `>` `>=` `<` `<=`
are registered as test names for `select('>', 2)` / `reject('==', 2)`; as in
Jinja2, `x is >= 2` is not valid template syntax.

## Globals and methods

Globals: `range(stop)` / `range(start, stop[, step])`, `dict(k=v, …)`,
`namespace(k=v, …)`, `cycler(*items)` (`.next()`, `.current`, `.reset()`) and `joiner(sep=", ")`
("" on the first call, `sep` afterwards) and `lipsum(n=5, html=True, min=20, max=100)` (seeded by
`Options.random_seed`).

Also: `{% autoescape expr %}…{% endautoescape %}` as a per-region switch; `super.super()`;
`Options.delimiters` (`block_start` … `comment_end`), `line_statement_prefix` and
`line_comment_prefix`, as Jinja2's arguments of the same names.

`namespace()` is the way to accumulate across a `{% for %}` body, because a
`{% set %}` inside a loop does not outlive the loop (that is the reference's
scoping, reproduced exactly):

```jinja
{% set ns = namespace(total=0) %}
{% for x in values %}{% set ns.total = ns.total + x %}{% endfor %}
{{ ns.total }}
```

Methods on values: strings have `upper` `lower` `title` `capitalize` `strip`
`lstrip` `rstrip` `split` `splitlines` `startswith` `endswith` `replace`
`count` `find` `join` `isdigit` `isalpha` `removeprefix` `removesuffix`; maps
have `items` `keys` `values` `get`; lists have `count` `index`; `loop` has
`cycle` and `changed`.

## Diagnostics

```zig
var diag: jinja.Diagnostic = .{};
var tmpl = env.compile(src, &diag) catch {
    std.debug.print("template error: {f}\n", .{&diag});   // "line 12: unknown filter — …"
    return;
};
const out = tmpl.render(gpa, ctx, &diag) catch {
    std.debug.print("render error: {f}\n", .{&diag});     // "line 4: 'address' is undefined"
    return;
};
```

`Diagnostic` owns a fixed buffer, so a message stays valid after the template
and the render arena are gone.

## Not provided

i18n (`{% trans %}`), arbitrary-precision integers and the
`attr` filter are absent; the reasons are in `SPEC.md` *What is deliberately
not done*, what may still come in *Backlog / deferred*.

## Verify

```sh
zig build test-jinja --summary all           # unit + conformance replay
zig build interop-jinja                      # re-run the live Python peer
zig build interop-jinja -- --capture         # re-take the transcript
```

Fuzzing the compiler and renderer is the deterministic driver `JINJA_FUZZ=<runs>[,<first seed>]`
(header of `src/fuzz_test.zig`), not `zig build ... --fuzz`.

The conformance suite replays `src/testdata/golden.json` — each case
an input the reference was given and the bytes **Python Jinja2 3.1.6** returned
for it — and compares byte for byte. That runs everywhere: no `python3`, no
subprocess, no foreign source in the module.

Taking that transcript is a separate program, `tools/interop.zig`, which renders
`tools/corpus.zig` with the real Jinja2 and is the only thing that can notice the
*reference* changing. It needs `python3` with `jinja2`; it is never built by
`test-jinja`, and `zig build check-interop` compiles it without running it. See
`SPEC.md` Verification for the design and what the transcript pins, and §6 for
the divergence table.
