// SPDX-License-Identifier: MIT
//! jinja — a Jinja2-compatible template engine.
//!
//! ```zig
//! var env = try jinja.Environment.init(gpa, .{});
//! defer env.deinit();
//!
//! var tmpl = try env.compile(
//!     \\interface {{ name }}
//!     \\{%- for v in vlans %}
//!     \\ switchport trunk allowed vlan add {{ v }}
//!     \\{%- endfor %}
//! , null);
//! defer tmpl.deinit();
//!
//! var arena: std.heap.ArenaAllocator = .init(gpa);
//! defer arena.deinit();
//! const ctx = try jinja.valueFrom(arena.allocator(), .{
//!     .name = "Gi1/0/1",
//!     .vlans = [_]u16{ 10, 20, 30 },
//! });
//! const out = try tmpl.render(gpa, ctx, null);
//! defer gpa.free(out);
//! ```
//!
//! ## What is covered
//!
//! `{{ … }}`, `{# … #}`, `{% if/elif/else %}`, `{% for %}` (with the full
//! `loop` object, an inline `if` filter, `{% else %}` and `recursive`),
//! `{% set %}` in both inline and block form, `{% filter %}`, `{% with %}`,
//! `{% do %}`, `{% raw %}`, the whole expression grammar including chained
//! comparisons, conditional expressions, slices, filters and tests, and every
//! whitespace control (`{%-`, `-%}`, `trim_blocks`, `lstrip_blocks`,
//! `keep_trailing_newline`).
//!
//! Template composition needs a `Loader` (`Environment.initWithLoader`):
//! `{% extends %}` + `{% block %}` with `super()`, `scoped`, `required` and
//! `{{ self.name() }}`; `{% include %}` with `ignore missing`,
//! `with`/`without context` and candidate lists; `{% import %}` and
//! `{% from … import … as … %}`; `{% macro %}` with defaults, `varargs`,
//! `kwargs` and introspection attributes; `{% call %}` / `caller()`. Without a
//! loader those tags are `error.NoLoader`, never a quiet nothing. What remains
//! unimplemented (i18n, the `{% autoescape %}` block, four filters) is a
//! compile error naming it — see SPEC.md §6.
//!
//! ## Two things a caller must decide, and this module refuses to guess
//!
//! **Undefined.** The default here is `.strict`: using a variable the context
//! does not have is an error. The reference implementation's default is the
//! opposite, and renders empty. For the workload this module exists for —
//! generating device configuration — an empty string where an address belonged
//! is worse than a failed render, so the default is inverted deliberately. Pass
//! `.undefined_policy = .lenient` for the reference's behaviour. Documented as
//! divergence D1 in SPEC.md.
//!
//! **Autoescaping.** Off unless `.autoescape = true`. There is no guessing from
//! a file extension (this module has no file loader), and `|safe`/`|escape`
//! behave as markupsafe's `Markup` does in both settings.
//!
//! ## Verification
//!
//! Every construct is anchored **byte-for-byte** against Python **Jinja2
//! 3.1.6** two ways: a live oracle that renders the same corpus in a
//! subprocess and compares (`reference_test.zig`), and a committed golden file
//! produced by that same reference so an offline run still asserts something
//! (`testdata/golden.json`). See SPEC.md for why both are kept.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Jinja2-compatible template engine — expressions, control flow, template inheritance/macros/imports, over a symlink-contained loader.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "Jinja2 3.1.x (pallets/jinja) — behaviour anchored byte-for-byte against it",
    .deps = .{ "unitext", "jsontext", "keyedhash" },
};

const lexer = @import("lexer.zig");
const parser = @import("parser.zig");
const ast = @import("ast.zig");
const value_mod = @import("value.zig");
const loader_mod = @import("loader.zig");
const render_mod = @import("render.zig");
const filters_mod = @import("filters.zig");

pub const Value = value_mod.Value;
pub const Str = value_mod.Str;
pub const Pair = value_mod.Pair;
pub const Map = value_mod.Map;
pub const Namespace = value_mod.Namespace;
pub const Gadget = value_mod.Gadget;
pub const Undefined = value_mod.Undefined;

/// Build a `Value` from ordinary Zig data — structs become ordered maps in
/// field order, `[]const u8` becomes a string, slices become lists.
pub const valueFrom = value_mod.from;
/// Adapter for `std.json.Value`. See SPEC.md §2 for why this, and not a
/// dependency on the `yaml` module, is the shipped adapter.
pub const valueFromJson = value_mod.fromJson;
/// markupsafe's escape set, exposed because callers registering their own
/// filters need exactly it.
pub const escapeAlloc = value_mod.escapeAlloc;

pub const Diagnostic = @import("diag.zig").Diagnostic;

/// Where `{% extends %}`, `{% include %}` and `{% import %}` find templates.
pub const Loader = loader_mod.Loader;
pub const MapLoader = loader_mod.MapLoader;
pub const DirLoader = loader_mod.DirLoader;
pub const LoaderError = loader_mod.Error;
/// The lexical half of `DirLoader`'s containment, exported so a caller writing
/// its own filesystem loader can reuse exactly the same rules.
pub const checkTemplateName = loader_mod.checkName;
pub const UndefinedPolicy = render_mod.UndefinedPolicy;
pub const Delimiters = lexer.Delimiters;

pub const Options = struct {
    autoescape: bool = false,
    undefined_policy: UndefinedPolicy = .strict,
    trim_blocks: bool = false,
    lstrip_blocks: bool = false,
    keep_trailing_newline: bool = false,
    /// Tag delimiters (Jinja2's `block_start_string` etc.): the six strings
    /// must be non-empty and the three start strings distinct, else a
    /// template fails to compile.
    delimiters: Delimiters = .{},
    /// Line statements (Jinja2 `line_statement_prefix`): a line whose first
    /// non-blank text is this prefix is a statement to the end of the line.
    line_statement_prefix: ?[]const u8 = null,
    /// Line comments (Jinja2 `line_comment_prefix`): from the prefix to the
    /// end of the line.
    line_comment_prefix: ?[]const u8 = null,
    max_output_bytes: usize = 64 << 20,
    /// Seed of the PRNG behind the `random` filter and `lipsum()` (the same
    /// seed gives the same output). The reference draws from Python's global
    /// `random`, which has no seed to match; set this from your own entropy
    /// where you want output that varies from render to render.
    random_seed: u64 = 0,
    /// Total bytes one render may take from its scratch arena.
    ///
    /// The depth caps below bound DEPTH; the per-operation caps in `value.zig`
    /// (`max_alloc`, `max_items`) bound ONE operation. Neither bounds a
    /// render's total work, and the arena is not reclaimed until the render
    /// ends, so both compose into an unbounded one: `{% macro m(n) %}…{{ m(n-1) }}{{ m(n-1) }}…`
    /// at depth 22 — a third of `max_call_depth` — took 3.8 GB and emitted
    /// **zero bytes**, so `max_output_bytes` never saw one, and
    /// `{{ ('a' * 30000)|replace('', 'b' * 30000) }}` multiplied two 64 MiB
    /// caps together from a 53-byte template
    /// (W2 re-audit, `jinja` F-B1/F-B2).
    max_render_bytes: usize = 256 << 20,
    /// Combined nesting bound for `{% extends %}`/`{% include %}`/
    /// `{% import %}`. An inheritance *cycle* is caught by name before this
    /// ever fires; this bounds everything a name check cannot see.
    max_template_depth: usize = 32,
    /// Nesting bound for macro calls, `{% call %}` bodies and `loop()`.
    max_call_depth: usize = 64,
    /// How many distinct templates one render may load.
    max_templates: usize = 256,
    /// Bound on how deep one template's syntax may nest: brackets, `not`/unary
    /// chains, `else` arms, each link of a `1+1+1`/`x|f|g`/`a.b.c` chain, each
    /// nested block body and each `{% elif %}`. Enforced at compile time, and
    /// therefore bounding the recursive evaluator too, since it bounds the tree
    /// the evaluator walks. Without it a template of 8 000 `(` overflows the
    /// parser's stack, one of 8 000 `|string` overflows the evaluator's, and
    /// 16 000 nested `{% if %}` overflow the parser's again — a segfault rather
    /// than an error. See `parser.Limits` for why the default is 256.
    max_nesting_depth: usize = 256,
    /// How many host-function calls one render may make (the template's own
    /// and those through `FilterCtx.call`). It counts calls; it does NOT bound
    /// the time spent inside one, so with untrusted templates every registered
    /// function must be cheap or bound itself.
    max_host_calls: usize = 1 << 20,
    /// The work one render may do, in steps; null (the default) for no limit.
    /// A step is one template statement or expression evaluated, one loop
    /// iteration, one item a filter, method or operator walks or builds, or 64
    /// bytes of text it reads or writes (SPEC §6.4). Past the budget the render
    /// fails with `error.StepBudgetExceeded`, which nothing in the template can
    /// catch; `Diagnostic.steps` says what a render used. The time inside a
    /// host function, filter or test is not measured.
    max_steps: ?u64 = null,
};

pub const CompileError = parser.Error;
pub const RenderError = render_mod.Error;
pub const Error = CompileError || RenderError;

/// Filter/test authoring surface, for `Environment.addFilter`/`addTest`.
pub const FilterCtx = filters_mod.Ctx;
pub const FilterFn = filters_mod.Fn;
pub const TestFn = filters_mod.TestFn;
pub const FilterArgs = filters_mod.Args;
pub const FilterError = filters_mod.Error;
pub const FilterKwarg = filters_mod.Kwarg;
/// Host functions callable from a template (`Environment.addFunction`, or
/// `functionValue` for one inside the context).
pub const HostFn = filters_mod.HostFn;
pub const Function = filters_mod.Function;

/// A context value that calls `f`. `f` is borrowed and must outlive every
/// render that sees the value; the value is valid for those renders only.
pub fn functionValue(f: *const Function) Value {
    return .{ .function = .{ .name = f.name, .impl = f } };
}

/// Owns the filter and test registries and the syntax options. Compiling a
/// template resolves every filter and test name against this environment, so
/// an environment must outlive the templates compiled from it.
pub const Environment = struct {
    gpa: std.mem.Allocator,
    options: Options,
    filters: std.StringHashMapUnmanaged(FilterFn) = .empty,
    tests: std.StringHashMapUnmanaged(TestFn) = .empty,
    /// Host functions: the role of the reference's `env.globals`. A name bound
    /// by the template or the context shadows them; they shadow the built-in
    /// globals (`range` …) of the same name.
    functions: std.StringHashMapUnmanaged(*Function) = .empty,
    /// Optional; without one, any composition tag is `error.NoLoader`.
    loader: ?Loader = null,

    pub fn init(gpa: std.mem.Allocator, options: Options) error{OutOfMemory}!Environment {
        return initWithLoader(gpa, options, null);
    }

    /// As `init`, with the loader that `{% extends %}`, `{% include %}` and
    /// `{% import %}` will use. The loader is borrowed and must outlive the
    /// environment.
    pub fn initWithLoader(
        gpa: std.mem.Allocator,
        options: Options,
        template_loader: ?Loader,
    ) error{OutOfMemory}!Environment {
        var env: Environment = .{ .gpa = gpa, .options = options, .loader = template_loader };
        errdefer env.deinit();
        for (filters_mod.builtin_filters) |e| try env.filters.put(gpa, e.name, e.func);
        for (filters_mod.builtin_tests) |e| try env.tests.put(gpa, e.name, e.func);
        return env;
    }

    pub fn deinit(self: *Environment) void {
        self.filters.deinit(self.gpa);
        self.tests.deinit(self.gpa);
        var it = self.functions.valueIterator();
        while (it.next()) |f| self.gpa.destroy(f.*);
        self.functions.deinit(self.gpa);
        self.* = undefined;
    }

    /// Register (or replace) a filter. `name` is borrowed and must outlive the
    /// environment. Not while a render of this environment is running: the
    /// registries are read without a lock by every render.
    pub fn addFilter(self: *Environment, name: []const u8, func: FilterFn) error{OutOfMemory}!void {
        try self.filters.put(self.gpa, name, func);
    }

    /// As `addFilter`: `name` is borrowed; not while a render is running.
    pub fn addTest(self: *Environment, name: []const u8, func: TestFn) error{OutOfMemory}!void {
        try self.tests.put(self.gpa, name, func);
    }

    /// Register (or replace) a host function callable as `{{ name(…) }}`.
    /// `user` is handed to `func` on every call, from every render, possibly
    /// from several threads at once: the pointee must be safe for that.
    /// Like `addFilter`/`addTest` it may not run while a render of this
    /// environment does (the table is read without a lock), and a name already
    /// registered keeps its `*Function`, so a `functionValue` taken earlier
    /// stays valid and sees the replacement. `name` is borrowed and must outlive the environment. Registering a
    /// built-in global's name (`range`, `dict`, …) replaces it for templates.
    pub fn addFunction(self: *Environment, name: []const u8, func: HostFn, user: ?*anyopaque) error{OutOfMemory}!void {
        const gop = try self.functions.getOrPut(self.gpa, name);
        if (!gop.found_existing) {
            errdefer _ = self.functions.remove(name);
            gop.value_ptr.* = try self.gpa.create(Function);
        }
        gop.value_ptr.*.* = .{ .name = name, .func = func, .user = user };
    }

    /// Parse `source` into a reusable `Template`. The template copies the
    /// source, so `source` need not outlive the call. `diag` (optional) is
    /// filled in on `error.TemplateSyntaxError`.
    pub fn compile(self: *const Environment, source: []const u8, diag: ?*Diagnostic) CompileError!Template {
        var scratch: Diagnostic = .{};
        const d = diag orelse &scratch;

        var arena: std.heap.ArenaAllocator = .init(self.gpa);
        errdefer arena.deinit();
        const a = arena.allocator();
        const owned = try a.dupe(u8, source);

        const lexed = lexer.lex(a, owned, .{
            .trim_blocks = self.options.trim_blocks,
            .lstrip_blocks = self.options.lstrip_blocks,
            .keep_trailing_newline = self.options.keep_trailing_newline,
            .delimiters = self.options.delimiters,
            .line_statement_prefix = self.options.line_statement_prefix,
            .line_comment_prefix = self.options.line_comment_prefix,
        }, d) catch |e| return e;

        const parsed = try parser.parse(a, lexed.pieces, .{
            .ctx = self,
            .hasFilter = hasFilterThunk,
            .hasTest = hasTestThunk,
        }, .{ .max_nesting_depth = self.options.max_nesting_depth }, d);

        return .{ .arena = arena, .parsed = parsed, .env = self };
    }

    /// Compile and render in one step, for the one-shot case.
    pub fn renderAlloc(
        self: *const Environment,
        gpa: std.mem.Allocator,
        source: []const u8,
        context: Value,
        diag: ?*Diagnostic,
    ) Error![]u8 {
        var tmpl = try self.compile(source, diag);
        defer tmpl.deinit();
        return tmpl.render(gpa, context, diag);
    }

    fn hasFilterThunk(ctx: *const anyopaque, name: []const u8) bool {
        const self: *const Environment = @ptrCast(@alignCast(ctx));
        return self.filters.contains(name);
    }

    fn hasTestThunk(ctx: *const anyopaque, name: []const u8) bool {
        const self: *const Environment = @ptrCast(@alignCast(ctx));
        return self.tests.contains(name);
    }

    fn filterLookup(ctx: *const anyopaque, name: []const u8) ?FilterFn {
        const self: *const Environment = @ptrCast(@alignCast(ctx));
        return self.filters.get(name);
    }

    fn functionLookup(ctx: *const anyopaque, name: []const u8) ?*const Function {
        const self: *const Environment = @ptrCast(@alignCast(ctx));
        return self.functions.get(name);
    }

    fn testLookup(ctx: *const anyopaque, name: []const u8) ?TestFn {
        const self: *const Environment = @ptrCast(@alignCast(ctx));
        return self.tests.get(name);
    }

    /// Compiles a *loaded* template into the render arena. Loaded templates go
    /// through exactly the same lexer, options and name resolution as the entry
    /// template — an included template naming a missing filter fails as loudly
    /// as a top-level one, just later, because it is only compiled when reached.
    fn compileInto(
        ctx: *const anyopaque,
        arena: std.mem.Allocator,
        source: []const u8,
        diag: *Diagnostic,
    ) parser.Error!ast.Parsed {
        const self: *const Environment = @ptrCast(@alignCast(ctx));
        const lexed = try lexer.lex(arena, source, .{
            .trim_blocks = self.options.trim_blocks,
            .lstrip_blocks = self.options.lstrip_blocks,
            .keep_trailing_newline = self.options.keep_trailing_newline,
            .delimiters = self.options.delimiters,
            .line_statement_prefix = self.options.line_statement_prefix,
            .line_comment_prefix = self.options.line_comment_prefix,
        }, diag);
        return parser.parse(arena, lexed.pieces, .{
            .ctx = self,
            .hasFilter = hasFilterThunk,
            .hasTest = hasTestThunk,
        }, .{ .max_nesting_depth = self.options.max_nesting_depth }, diag);
    }
};

/// A compiled template: an arena holding the source copy and the tree, plus a
/// borrowed pointer to the environment that compiled it. Immutable after
/// compilation, so one template may be rendered from several threads at once
/// (each render allocates its own scratch arena).
pub const Template = struct {
    arena: std.heap.ArenaAllocator,
    parsed: ast.Parsed,
    env: *const Environment,

    pub fn deinit(self: *Template) void {
        self.arena.deinit();
        self.* = undefined;
    }

    /// Render to a freshly allocated buffer owned by the caller.
    pub fn render(
        self: *const Template,
        gpa: std.mem.Allocator,
        context: Value,
        diag: ?*Diagnostic,
    ) RenderError![]u8 {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        errdefer aw.deinit();
        try self.renderTo(gpa, &aw.writer, context, diag);
        return aw.toOwnedSlice() catch error.OutOfMemory;
    }

    /// Render into `out`. `gpa` backs a scratch arena that is released before
    /// this returns, so intermediate values never outlive the call.
    pub fn renderTo(
        self: *const Template,
        gpa: std.mem.Allocator,
        out: *std.Io.Writer,
        context: Value,
        diag: ?*Diagnostic,
    ) RenderError!void {
        var scratch: Diagnostic = .{};
        const d = diag orelse &scratch;
        // A diagnostic reused from an earlier failure must not make this
        // render's first error look like a later one ("first reason wins").
        d.len = 0;
        d.line = 0;
        d.steps = 0;
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        var budget: RenderBudget = .{
            .parent = arena.allocator(),
            .remaining = self.env.options.max_render_bytes,
        };
        render_mod.render(budget.allocator(), self.parsed, context, .{
            .autoescape = self.env.options.autoescape,
            .undefined_policy = self.env.options.undefined_policy,
            .max_output_bytes = self.env.options.max_output_bytes,
            .max_template_depth = self.env.options.max_template_depth,
            .max_call_depth = self.env.options.max_call_depth,
            .max_templates = self.env.options.max_templates,
            .max_host_calls = self.env.options.max_host_calls,
            .max_steps = self.env.options.max_steps,
            .random_seed = self.env.options.random_seed,
        }, .{
            .ctx = self.env,
            .filter = Environment.filterLookup,
            .test_fn = Environment.testLookup,
            .function = Environment.functionLookup,
            .loader = self.env.loader,
            .compile = Environment.compileInto,
        }, out, d) catch |e| {
            // An exhausted budget arrives as `OutOfMemory` because that is the
            // only thing an allocator may report. Reporting it as `OutOfMemory`
            // to the caller would be the same misclassification a real OOM is
            // not: the machine has memory, this render asked for too much.
            if (e == error.OutOfMemory and budget.exhausted) {
                d.set(0, "render exceeded max_render_bytes ({d})", .{self.env.options.max_render_bytes});
                return error.RenderBudgetExceeded;
            }
            return e;
        };
    }
};

/// Charges a render's scratch arena against `Options.max_render_bytes`. Only
/// `alloc`/`remap` grow the total; the arena never really frees, so neither
/// does this.
const RenderBudget = struct {
    parent: std.mem.Allocator,
    remaining: usize,
    exhausted: bool = false,

    fn allocator(self: *RenderBudget) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = alloc,
            .resize = resize,
            .remap = remap,
            .free = free,
        } };
    }

    fn take(self: *RenderBudget, n: usize) bool {
        if (n > self.remaining) {
            self.exhausted = true;
            return false;
        }
        self.remaining -= n;
        return true;
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *RenderBudget = @ptrCast(@alignCast(ctx));
        if (!self.take(len)) return null;
        return self.parent.rawAlloc(len, a, ra);
    }

    fn resize(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self: *RenderBudget = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len and !self.take(new_len - memory.len)) return false;
        return self.parent.rawResize(memory, a, new_len, ra);
    }

    fn remap(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self: *RenderBudget = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len and !self.take(new_len - memory.len)) return null;
        return self.parent.rawRemap(memory, a, new_len, ra);
    }

    fn free(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *RenderBudget = @ptrCast(@alignCast(ctx));
        self.parent.rawFree(memory, a, ra);
    }
};

/// The one-liner: default options, compile and render, caller owns the result.
pub fn renderAlloc(
    gpa: std.mem.Allocator,
    source: []const u8,
    context: Value,
    options: Options,
    diag: ?*Diagnostic,
) Error![]u8 {
    var env = try Environment.init(gpa, options);
    defer env.deinit();
    return env.renderAlloc(gpa, source, context, diag);
}

test {
    _ = @import("value.zig");
    _ = @import("lexer.zig");
    _ = @import("lorem.zig");
    _ = @import("urlize.zig");
    _ = @import("pprint.zig");
    _ = @import("parser.zig");
    _ = @import("ast.zig");
    _ = @import("render.zig");
    _ = @import("filters.zig");
    _ = @import("diag.zig");
    _ = @import("engine_test.zig");
    _ = @import("function_test.zig");
    _ = @import("budget_test.zig");
    _ = @import("chain_scope_test.zig");
    _ = @import("scope_test.zig");
    _ = @import("mutation_test.zig");
    _ = @import("conform.zig");
    _ = @import("reference_replay_test.zig");
    _ = @import("bench.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("loader.zig");
    _ = @import("loader_test.zig");
}
