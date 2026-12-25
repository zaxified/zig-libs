// SPDX-License-Identifier: MIT
//! Walks the tree and writes the output.
//!
//! Scoping is the part worth reading twice: a `{% for %}` (and `{% with %}`)
//! pushes a frame, `{% if %}` does not, and `{% set %}` always writes to the
//! innermost frame. That is what makes `{% set total = total + 1 %}` inside a
//! loop *not* survive the loop — a behaviour that surprises everyone once and
//! is nonetheless the reference's, which is why `namespace()` exists.

const std = @import("std");
const ast = @import("ast.zig");
const value = @import("value.zig");
const filters = @import("filters.zig");
const lorem = @import("lorem.zig");
const loader_mod = @import("loader.zig");
const parser = @import("parser.zig");
const Diagnostic = @import("diag.zig").Diagnostic;

const Value = value.Value;
const Expr = ast.Expr;
const Node = ast.Node;

pub const Error = value.Error || error{
    /// The output exceeded `Options.max_output_bytes`.
    OutputTooLarge,
    /// The render's total scratch allocation exceeded
    /// `Options.max_render_bytes`. Distinct from `OutOfMemory`: the machine
    /// has memory, this render asked for more than it is allowed.
    RenderBudgetExceeded,
    /// Called something that is not callable, or a method a value does not have.
    NotCallable,
    /// A filter/test named at compile time vanished from the registry.
    UnknownFilter,
    /// A composition tag named a template the loader does not have.
    TemplateNotFound,
    /// A composition tag was reached with no loader configured.
    NoLoader,
    /// `a extends b extends a` — caught structurally, before it can recurse.
    TemplateCycle,
    /// A depth cap was hit: template nesting, macro calls, or `loop()`.
    TooDeep,
    /// A loaded template failed to compile.
    TemplateSyntaxError,
    /// `{% block x required %}` reached without a derived template overriding
    /// it, or `{{ super() }}` with no parent definition.
    BlockError,
    /// A macro was called with arguments it does not accept.
    BadCall,
    /// The loader itself failed (I/O, size cap, a name it refuses).
    LoaderFailed,
    /// The render needed more steps than `Options.max_steps` allows.
    StepBudgetExceeded,
};

pub const UndefinedPolicy = enum {
    /// Any *use* of an undefined value is an error, including rendering it.
    /// The default here, and a deliberate divergence from the reference — see
    /// README.md and SPEC.md §4.
    strict,
    /// The reference implementation's default `Undefined`: renders as the empty
    /// string and is falsey, but errors on attribute access, iteration and
    /// arithmetic.
    lenient,
};

pub const Options = struct {
    /// HTML-escape every rendered value that is not marked safe. Explicit in
    /// both directions; there is no per-extension guessing.
    autoescape: bool = false,
    undefined_policy: UndefinedPolicy = .strict,
    /// A ceiling on rendered bytes, so a runaway loop fails loudly rather than
    /// eating the machine.
    max_output_bytes: usize = 64 << 20,
    /// How deeply templates may nest through `{% extends %}`, `{% include %}`
    /// and `{% import %}` combined. A cycle in the inheritance chain is caught
    /// exactly by its names; this bounds everything else.
    max_template_depth: usize = 32,
    /// How deeply macros (and `{% call %}` bodies, and `loop()`) may nest.
    max_call_depth: usize = 64,
    /// How many distinct templates one render may load.
    max_templates: usize = 256,
    /// Seed of the render's PRNG (`random` filter, `lipsum()`): the same seed
    /// gives the same picks. The reference uses Python's unseeded global
    /// `random`, so no output can be pinned to it.
    random_seed: u64 = 0,
    /// How many host-function calls one render may make (the template's own
    /// and those made through `Ctx.call`). It counts calls; it does NOT bound
    /// the time spent inside one, so with untrusted templates every registered
    /// function must be cheap or bound itself.
    max_host_calls: usize = 1 << 20,
    /// The step budget of one render; null for none (SPEC §6.4).
    max_steps: ?u64 = null,
};

/// How the renderer reaches the environment's filter/test registries without
/// this file depending on the environment.
pub const Lookup = struct {
    ctx: *const anyopaque,
    filter: *const fn (ctx: *const anyopaque, name: []const u8) ?filters.Fn,
    test_fn: *const fn (ctx: *const anyopaque, name: []const u8) ?filters.TestFn,
    /// The environment's host functions (`Environment.addFunction`).
    function: *const fn (ctx: *const anyopaque, name: []const u8) ?*const filters.Function,
    /// Where `{% extends %}`/`{% include %}`/`{% import %}` get their bytes.
    /// `null` makes every composition tag `error.NoLoader` — a template that
    /// names another template on an environment with no loader is a mistake
    /// worth reporting, not something to render around.
    loader: ?loader_mod.Loader = null,
    /// Compiles loaded source into a tree using the render arena. Owned by the
    /// environment so this file never has to know about filter registries.
    compile: *const fn (
        ctx: *const anyopaque,
        arena: std.mem.Allocator,
        source: []const u8,
        diag: *Diagnostic,
    ) parser.Error!ast.Parsed,
};

/// A scope. Held by POINTER everywhere (`[]const *Frame`), never by value: a
/// macro closes over the frames it was defined in, and a hash map copied by
/// value would be left pointing at freed storage the moment the original grew.
const Frame = std.StringArrayHashMapUnmanaged(Value);

/// One loaded, compiled template.
const Unit = struct {
    name: []const u8,
    parsed: ast.Parsed,
};

/// The templates whose blocks resolve together, most derived first.
const Chain = std.ArrayList(*Unit);
const empty_chain: Chain = .empty;

/// The scope a macro carries with it, allocated in the render arena so it
/// outlives the statement that created it. `render.zig` owns every cast of
/// `value.MacroRef.impl` to this type.
const MacroImpl = struct {
    def: *const ast.MacroDef,
    /// The frame stack visible to the body, innermost last.
    captured: []const *Frame,
    /// Whether the render context is still visible. `{% import %}` without
    /// context hides it; a locally defined macro keeps it.
    keep_context: bool,
    /// The chain of the template the macro is written in: `self` in its body
    /// is that template's, not the caller's.
    chain: *const Chain,
    /// A block rendered through `self.name()`: it has no parameters, and its
    /// `super()` starts at this definition.
    block: ?BlockFrame = null,
    block_body: ?[]const Node = null,
};

/// What a `recursive` loop value needs to re-enter its body from anywhere: the
/// loop itself and the scope it stands in, captured like a macro's
/// (`MacroImpl`), because the reference's `loop(...)` is a closure over it.
const RecursiveLoop = struct {
    def: ast.For,
    captured: []const *Frame,
    keep_context: bool,
    ae: bool,
    chain: *const Chain,
    prelude: bool,
};

/// A macro with no parameters and no body of its own — the shape `self.x()`
/// needs, where the body comes from `MacroImpl.block_body`.
const empty_macro_def: ast.MacroDef = .{ .name = "block", .params = &.{}, .body = &.{} };

/// One entry of the block-resolution stack, so `{{ super() }}` knows which
/// definition it is standing on.
const BlockFrame = struct {
    name: []const u8,
    /// Index into `chain` of the definition currently rendering.
    chain_index: usize,
};

pub fn render(
    arena: std.mem.Allocator,
    parsed: ast.Parsed,
    context: Value,
    opts: Options,
    lookup: Lookup,
    out: *std.Io.Writer,
    diag: *Diagnostic,
) Error!void {
    var counting: Counting = .{ .inner = out, .limit = opts.max_output_bytes };
    var r: Renderer = .{
        .arena = arena,
        .opts = opts,
        .prng = .init(opts.random_seed),
        .ae = opts.autoescape,
        .lookup = lookup,
        .out = &counting,
        .diag = diag,
        .context = context,
        .limited = opts.max_steps != null,
        .steps_left = opts.max_steps orelse std.math.maxInt(u64),
    };
    const entry = try arena.create(Unit);
    entry.* = .{ .name = "<string>", .parsed = parsed };
    try r.pushFrame();
    const result = r.renderUnit(entry);
    if (opts.max_steps) |max| {
        diag.steps = max - r.steps_left;
        // Whatever the error became on the way up (or if host code caught it
        // and the render went on), an exhausted budget is what the caller hears.
        if (r.exhausted) {
            diag.set(0, "render exceeded max_steps ({d})", .{max});
            return error.StepBudgetExceeded;
        }
    }
    return result;
}

/// Enforces `max_output_bytes`. Not a `std.Io.Writer` implementation — the
/// renderer only ever appends whole slices, so a two-method shim is enough and
/// avoids a vtable in the hot path.
const Counting = struct {
    inner: *std.Io.Writer,
    limit: usize,
    written: usize = 0,

    fn writeAll(self: *Counting, bytes: []const u8) Error!void {
        self.written += bytes.len;
        if (self.written > self.limit) return error.OutputTooLarge;
        self.inner.writeAll(bytes) catch return error.OutOfMemory;
    }
};

const Renderer = struct {
    arena: std.mem.Allocator,
    opts: Options,
    prng: std.Random.DefaultPrng,
    /// Autoescaping right now: `opts.autoescape`, changed inside an
    /// `{% autoescape %}` block.
    ae: bool,
    lookup: Lookup,
    out: *Counting,
    diag: *Diagnostic,
    context: Value,
    frames: std.ArrayList(*Frame) = .empty,
    /// Bound while a `{% filter %}`/`{% set %}` block's chain is evaluated.
    block_input: ?Value = null,
    /// The inheritance chain, most-derived first. Empty until a unit renders.
    /// Held by pointer, so what captured it (a macro, a recursive loop) sees the
    /// parents the chain gains after the capture, like the reference's blocks.
    chain: *const Chain = &empty_chain,
    /// Which block definitions are currently on the stack, for `super()`.
    block_stack: std.ArrayList(BlockFrame) = .empty,
    /// Per-render template cache: a name is loaded and compiled at most once.
    cache: std.StringHashMapUnmanaged(*Unit) = .empty,
    template_depth: usize = 0,
    call_depth: usize = 0,
    /// Host calls made so far, against `Options.max_host_calls`.
    host_calls: usize = 0,
    /// The reason a host function gave through `Ctx.failWith` (valid until the
    /// call returns).
    host_msg: [filters.Ctx.message_cap]u8 = undefined,
    host_msg_len: usize = 0,
    loads: usize = 0,
    /// Set once `{% extends %}` has run, while the rest of the child's top-level
    /// nodes run for their side effects: their own text and `{{ … }}` go
    /// nowhere and block positions are skipped. It belongs to the place the
    /// nodes are written in, so a macro body or a `{% set %}` block run from
    /// there still produces its text.
    prelude: bool = false,
    /// Lazily built `self` object.
    self_ns: ?*value.Namespace = null,
    /// Set by an `{% extends %}` node during a prelude pass.
    pending_parent: ?[]const u8 = null,
    /// The `{% call %}` body waiting to be handed to the macro being invoked.
    pending_caller: ?Value = null,
    /// True while an `{% import %}`ed template runs, so macros defined there
    /// do not capture the importing render's context.
    in_module: bool = false,
    /// `Options.max_steps` is set: values are measured. Off, only the plain
    /// subtractions in `charge` remain, from a budget that cannot run out.
    limited: bool,
    steps_left: u64,
    /// The budget ran out. Sticky: it stays the render's answer.
    exhausted: bool = false,

    // ── step budget (SPEC §6.4) ─────────────────────────────────────────────

    fn charge(self: *Renderer, n: u64) Error!void {
        if (n > self.steps_left) {
            self.steps_left = 0;
            self.exhausted = true;
            return error.StepBudgetExceeded;
        }
        self.steps_left -= n;
    }

    /// One step per 64 bytes.
    fn chargeBytes(self: *Renderer, n: usize) Error!void {
        return self.charge(n / 64);
    }

    /// The weight of the value itself: a string's bytes, one step per item of
    /// a container (not what the items hold). The cost of a result.
    fn chargeShallow(self: *Renderer, v: Value) Error!void {
        if (!self.limited) return;
        switch (v) {
            .string => |s| try self.chargeBytes(s.bytes.len),
            .list, .tuple => |items| try self.charge(items.len),
            .map => |m| try self.charge(m.pairs.len),
            .namespace => |ns| try self.charge(ns.pairs.items.len),
            else => {},
        }
    }

    /// The weight of everything the value holds: the cost of an operand that is
    /// walked (stringified, compared, sorted). Charged while walking, so a
    /// structure that shares itself many times over ends with the budget.
    /// `compared`: the walk is a comparison, where a mapping is matched key by
    /// key against the other side (square of its size).
    fn chargeDeep(self: *Renderer, v: Value, compared: bool) Error!void {
        if (!self.limited) return;
        return self.walk(v, compared, 0);
    }

    fn walk(self: *Renderer, v: Value, compared: bool, depth: usize) Error!void {
        if (depth > value.max_value_depth) return error.OutOfRange;
        switch (v) {
            .string => |s| try self.chargeBytes(s.bytes.len),
            .list, .tuple => |items| {
                try self.charge(items.len);
                for (items) |e| try self.walk(e, compared, depth + 1);
            },
            .map => |m| try self.walkPairs(m.pairs, compared, depth),
            .namespace => |ns| try self.walkPairs(ns.pairs.items, compared, depth),
            else => {},
        }
    }

    fn walkPairs(self: *Renderer, pairs: []const value.Pair, compared: bool, depth: usize) Error!void {
        try self.charge(pairs.len);
        if (compared) try self.chargeSquare(pairs.len);
        for (pairs) |p| {
            try self.walk(p.key, compared, depth + 1);
            try self.walk(p.value, compared, depth + 1);
        }
    }

    /// For an operation quadratic in the number of entries: n²/64 steps.
    fn chargeSquare(self: *Renderer, n: usize) Error!void {
        const wide: u64 = n;
        try self.charge((wide *| wide) / 64);
    }

    /// A lookup by key: mappings are searched linearly.
    fn chargeLookup(self: *Renderer, obj: Value) Error!void {
        switch (obj) {
            .map => |m| try self.charge(m.pairs.len / 64),
            .namespace => |ns| try self.charge(ns.pairs.items.len / 64),
            else => {},
        }
    }

    fn chargeArgs(self: *Renderer, args: filters.Args, deep: bool) Error!void {
        if (!self.limited) return;
        for (args.pos) |a| if (deep) try self.chargeDeep(a, false) else try self.chargeShallow(a);
        for (args.kw) |k| if (deep) try self.chargeDeep(k.value, false) else try self.chargeShallow(k.value);
    }

    fn fail(self: *Renderer, line: usize, comptime fmt: []const u8, args: anytype, e: Error) Error {
        self.diag.set(line, fmt, args);
        return e;
    }

    // ── scopes ──────────────────────────────────────────────────────────────

    fn newFrame(self: *Renderer) Error!*Frame {
        const f = try self.arena.create(Frame);
        f.* = .empty;
        return f;
    }

    fn pushFrame(self: *Renderer) Error!void {
        try self.frames.append(self.arena, try self.newFrame());
    }

    fn pop(self: *Renderer) void {
        _ = self.frames.pop();
    }

    fn define(self: *Renderer, name: []const u8, v: Value) Error!void {
        try self.frames.items[self.frames.items.len - 1].put(self.arena, name, v);
    }

    fn resolve(self: *Renderer, name: []const u8) Value {
        var i = self.frames.items.len;
        while (i > 0) {
            i -= 1;
            if (self.frames.items[i].get(name)) |v| return v;
        }
        switch (self.context) {
            .map => |m| if (m.get(name)) |v| return v,
            .namespace => |ns| if (ns.get(name)) |v| return v,
            else => {},
        }
        if (self.lookup.function(self.lookup.ctx, name)) |f|
            return .{ .function = .{ .name = f.name, .impl = f } };
        if (std.mem.eql(u8, name, "self")) {
            if (self.selfObject()) |ns| return .{ .namespace = ns } else |_| {}
        }
        return .{ .undef = .{ .name = name } };
    }

    /// Swap in a whole new scope stack — what a macro call, an `{% import %}`
    /// and a non-`scoped` block all need. The caller restores.
    fn swapFrames(self: *Renderer, frames: std.ArrayList(*Frame)) std.ArrayList(*Frame) {
        const old = self.frames;
        self.frames = frames;
        return old;
    }

    fn framesFrom(self: *Renderer, captured: []const *Frame) Error!std.ArrayList(*Frame) {
        var list: std.ArrayList(*Frame) = .empty;
        try list.appendSlice(self.arena, captured);
        try list.append(self.arena, try self.newFrame());
        return list;
    }

    // ── nodes ───────────────────────────────────────────────────────────────

    fn renderNodes(self: *Renderer, nodes: []const Node) Error!void {
        for (nodes) |n| try self.renderNode(n);
    }

    fn renderNode(self: *Renderer, n: Node) Error!void {
        try self.charge(1);
        switch (n) {
            .text => |t| if (!self.prelude) {
                try self.chargeBytes(t.len);
                try self.out.writeAll(t);
            },
            .output => |o| {
                // In a child template's prelude, output is suppressed and the
                // expression is not evaluated at all — the reference discards
                // everything outside a block, and evaluating it anyway would
                // invent errors a real render never sees.
                if (self.prelude) return;
                const v = try self.eval(o.expr, o.line);
                try self.emit(v, o.line);
            },
            .if_ => |b| {
                if (try self.truthy(b.cond, 0)) try self.renderNodes(b.body) else try self.renderNodes(b.orelse_);
            },
            .for_ => |f| try self.renderFor(f),
            .set => |s| {
                const v = try self.eval(s.expr, 0);
                try self.assign(s.target, v, 0);
            },
            .set_block => |s| {
                const v = blk: {
                    // Its text is wanted even where the top level prints nothing.
                    const saved_prelude = self.prelude;
                    self.prelude = false;
                    defer self.prelude = saved_prelude;
                    break :blk try self.captureBlock(s.body, s.filter);
                };
                try self.assign(s.target, v, 0);
            },
            .filter_block => |fb| try self.emit(try self.captureBlock(fb.body, fb.filter), 0),
            .with => |wth| {
                try self.pushFrame();
                defer self.pop();
                for (wth.assignments) |a| {
                    const v = try self.eval(a.expr, 0);
                    try self.assign(a.target, v, 0);
                }
                try self.renderNodes(wth.body);
            },
            .autoescape => |a| {
                const on = try self.truthy(a.expr, 0);
                const saved = self.ae;
                self.ae = on;
                defer self.ae = saved;
                // A scope of its own: what is set inside is not seen after it.
                try self.pushFrame();
                defer self.pop();
                try self.renderNodes(a.body);
            },
            .do => |d| _ = try self.eval(d.expr, d.line),

            // ── composition ────────────────────────────────────────────────
            .extends => |e| {
                // The name is evaluated HERE so it can depend on a `{% set %}`
                // above it. What stands above has printed already, as in the
                // reference; from here on only the parent prints.
                const name = try self.eval(e.name, e.line);
                self.pending_parent = try self.templateName(name, e.line);
                self.prelude = true;
            },
            .block => |b| {
                if (self.prelude) return;
                try self.renderBlockNamed(b.name, b.line);
            },
            .include => |i| try self.renderInclude(i),
            .import => |i| {
                const ns = try self.importModule(i.name, i.with_context, i.line);
                try self.define(i.target, .{ .namespace = ns });
            },
            .from_import => |i| {
                const ns = try self.importModule(i.template, i.with_context, i.line);
                for (i.names) |alias| {
                    // A name the module does not define is undefined, not an
                    // error — verified against the reference.
                    try self.define(alias.as, ns.get(alias.name) orelse .{ .undef = .{ .name = alias.name } });
                }
            },
            .macro => |m| try self.define(m.def.name, try self.makeMacro(m.def, null)),
            .call_block => |c| try self.renderCallBlock(c),
        }
    }

    // ── templates: loading, the inheritance chain, blocks ───────────────────

    fn templateName(self: *Renderer, v: Value, line: usize) Error![]const u8 {
        if (v == .undef) return self.fail(line, "template name '{s}' is undefined", .{v.undef.name}, error.UndefinedValue);
        if (v != .string) return self.fail(line, "a template name must be a string, not {s}", .{v.typeName()}, error.TypeMismatch);
        return v.string.bytes;
    }

    /// Load + compile `name`, or null when the loader has no such template.
    /// Cached for the whole render, so a template included in a loop compiles
    /// once and a diamond inheritance graph loads each side once.
    fn loadUnit(self: *Renderer, name: []const u8, line: usize) Error!?*Unit {
        if (self.cache.get(name)) |u| return u;
        const ldr = self.lookup.loader orelse
            return self.fail(line, "'{s}' cannot be loaded: this environment has no loader", .{name}, error.NoLoader);
        if (self.loads >= self.opts.max_templates)
            return self.fail(line, "this render has already loaded {d} templates", .{self.loads}, error.TooDeep);

        const source = ldr.load(ldr.ctx, self.arena, name) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.LoaderFailed => return self.fail(line, "the loader refused or failed on '{s}'", .{name}, error.LoaderFailed),
        } orelse return null;

        self.loads += 1;
        try self.chargeBytes(source.len);
        const parsed = self.lookup.compile(self.lookup.ctx, self.arena, source, self.diag) catch {
            // The compile diagnostic lives in `self.diag`'s own buffer, so it
            // has to be copied out before that buffer is rewritten — printing
            // straight from it aliases source and destination.
            var copy: [512]u8 = undefined;
            const msg = self.diag.message();
            const n = @min(msg.len, copy.len);
            @memcpy(copy[0..n], msg[0..n]);
            return self.fail(self.diag.line, "in template '{s}': {s}", .{ name, copy[0..n] }, error.TemplateSyntaxError);
        };

        const u = try self.arena.create(Unit);
        u.* = .{ .name = try self.arena.dupe(u8, name), .parsed = parsed };
        try self.cache.put(self.arena, u.name, u);
        return u;
    }

    fn requireUnit(self: *Renderer, name: []const u8, line: usize) Error!*Unit {
        return (try self.loadUnit(name, line)) orelse
            self.fail(line, "template '{s}' not found", .{name}, error.TemplateNotFound);
    }

    /// Render one template as the entry of its own inheritance chain.
    ///
    /// A template that extends does not render its own body: its top-level
    /// nodes run once for their side effects (a `{% set %}` there IS visible to
    /// the blocks — verified against the reference), output suppressed, and the
    /// chain's ROOT-most template is what actually produces bytes, with block
    /// positions resolving to the most derived definition.
    fn renderUnit(self: *Renderer, entry: *Unit) Error!void {
        if (self.template_depth >= self.opts.max_template_depth)
            return self.fail(0, "template nesting deeper than {d}", .{self.opts.max_template_depth}, error.TooDeep);
        self.template_depth += 1;
        defer self.template_depth -= 1;

        const saved_chain = self.chain;
        defer self.chain = saved_chain;
        // Nested in a child's own top level (`{% include %}`), this must not
        // take the parent that child has already named.
        const saved_prelude = self.prelude;
        const saved_parent = self.pending_parent;
        self.prelude = false;
        defer {
            self.prelude = saved_prelude;
            self.pending_parent = saved_parent;
        }

        if (entry.parsed.extends == null) {
            const one = try self.arena.create(Chain);
            one.* = .empty;
            try one.append(self.arena, entry);
            self.chain = one;
            return self.renderNodes(entry.parsed.nodes);
        }

        const chain = try self.arena.create(Chain);
        chain.* = .empty;
        try chain.append(self.arena, entry);
        self.chain = chain;

        var cur = entry;
        while (cur.parsed.extends != null) {
            self.prelude = false;
            self.pending_parent = null;
            try self.renderNodes(cur.parsed.nodes);
            // An `{% extends %}` in an untaken branch: the template has printed
            // itself and has no parent.
            const parent_name = self.pending_parent orelse return;
            self.pending_parent = null;

            for (chain.items) |seen| if (std.mem.eql(u8, seen.name, parent_name))
                return self.fail(0, "inheritance cycle: '{s}' is already in the chain", .{parent_name}, error.TemplateCycle);
            if (chain.items.len >= self.opts.max_template_depth)
                return self.fail(0, "inheritance chain longer than {d}", .{self.opts.max_template_depth}, error.TooDeep);

            const parent = try self.requireUnit(parent_name, 0);
            try chain.append(self.arena, parent);
            // `self` built before the parent was known has only the child's blocks.
            self.self_ns = null;
            cur = parent;
        }

        self.prelude = false;
        try self.renderNodes(cur.parsed.nodes);
    }

    /// The most derived definition of `name`, as an index into `chain`.
    fn resolveBlock(self: *Renderer, name: []const u8, from: usize) ?struct { idx: usize, def: ast.BlockDef } {
        var i = from;
        while (i < self.chain.items.len) : (i += 1) {
            for (self.chain.items[i].parsed.blocks) |b| {
                if (std.mem.eql(u8, b.name, name)) return .{ .idx = i, .def = b };
            }
        }
        return null;
    }

    fn renderBlockNamed(self: *Renderer, name: []const u8, line: usize) Error!void {
        const found = self.resolveBlock(name, 0) orelse return;
        try self.renderBlockDef(name, found.idx, found.def, line);
    }

    fn renderBlockDef(self: *Renderer, name: []const u8, idx: usize, def: ast.BlockDef, line: usize) Error!void {
        if (def.required)
            return self.fail(line, "required block '{s}' was not overridden by a derived template", .{name}, error.BlockError);

        try self.block_stack.append(self.arena, .{ .name = name, .chain_index = idx });
        defer _ = self.block_stack.pop();

        if (def.scoped) {
            // `scoped` is the opt-in that lets the body see the enclosing
            // loop's variables.
            try self.pushFrame();
            defer self.pop();
            return self.renderNodes(def.body);
        }
        // Without it a block sees only template-level names — which is why a
        // block inside a `{% for %}` cannot read the loop variable.
        var sub: std.ArrayList(*Frame) = .empty;
        try sub.append(self.arena, self.frames.items[0]);
        try sub.append(self.arena, try self.newFrame());
        const saved = self.swapFrames(sub);
        defer _ = self.swapFrames(saved);
        try self.renderNodes(def.body);
    }

    /// `{{ super() }}` — the next definition of the block currently rendering.
    fn doSuper(self: *Renderer, line: usize) Error!Value {
        return self.doSuperN(1, line);
    }

    /// `levels` definitions up: 1 is `super()`, 2 is `super.super()`.
    fn doSuperN(self: *Renderer, levels: usize, line: usize) Error!Value {
        if (self.block_stack.items.len == 0)
            return self.fail(line, "super() outside a block", .{}, error.BlockError);
        const top = self.block_stack.items[self.block_stack.items.len - 1];
        var found = self.resolveBlock(top.name, top.chain_index + 1) orelse
            return self.fail(line, "super() in block '{s}' has no parent definition", .{top.name}, error.BlockError);
        for (1..levels) |_| {
            found = self.resolveBlock(top.name, found.idx + 1) orelse
                return self.fail(line, "super.super() in block '{s}' has no definition that far up", .{top.name}, error.BlockError);
        }

        var aw: std.Io.Writer.Allocating = .init(self.arena);
        var sub: Counting = .{ .inner = &aw.writer, .limit = self.out.limit, .written = self.out.written };
        const saved = self.out;
        self.out = &sub;
        self.renderBlockDef(top.name, found.idx, found.def, line) catch |e| {
            self.out = saved;
            return e;
        };
        self.out = saved;
        self.out.written = sub.written;
        return .{ .string = .{ .bytes = aw.written(), .safe = self.ae } };
    }

    /// `self` — every block of the current chain as a callable, resolved the
    /// same way a block position resolves.
    fn selfObject(self: *Renderer) Error!*value.Namespace {
        if (self.self_ns) |ns| return ns;
        const ns = try self.arena.create(value.Namespace);
        ns.* = .{};
        for (self.chain.items) |u| {
            for (u.parsed.blocks) |b| {
                if (ns.get(b.name) != null) continue;
                const found = self.resolveBlock(b.name, 0) orelse continue;
                const impl = try self.arena.create(MacroImpl);
                impl.* = .{
                    .def = &empty_macro_def,
                    .captured = try self.arena.dupe(*Frame, self.frames.items[0..1]),
                    .keep_context = true,
                    .chain = self.chain,
                    .block = .{ .name = b.name, .chain_index = found.idx },
                    .block_body = found.def.body,
                };
                try ns.set(self.arena, b.name, .{ .macro = .{ .name = b.name, .impl = impl } });
            }
        }
        self.self_ns = ns;
        return ns;
    }

    // ── include / import ───────────────────────────────────────────────────

    fn renderInclude(self: *Renderer, i: ast.Include) Error!void {
        const v = try self.eval(i.names, i.line);
        const candidates: []const Value = switch (v) {
            .list, .tuple => |items| items,
            else => blk: {
                const one = try self.arena.alloc(Value, 1);
                one[0] = v;
                break :blk one;
            },
        };
        for (candidates) |c| {
            // A missing name is asked of the loader every time.
            try self.charge(1);
            const name = try self.templateName(c, i.line);
            const unit = try self.loadUnit(name, i.line) orelse continue;
            return self.renderNested(unit, i.with_context);
        }
        if (i.ignore_missing) return;
        return self.fail(i.line, "none of the included templates could be loaded", .{}, error.TemplateNotFound);
    }

    /// Render `unit` inside the current render. With context it sees everything
    /// currently in scope (including loop variables) but its own `{% set %}`s
    /// do not leak back; without context it starts from nothing at all — not
    /// even the render context, which the reference also hides.
    fn renderNested(self: *Renderer, unit: *Unit, with_context: bool) Error!void {
        const saved_ctx = self.context;
        const saved_self = self.self_ns;
        // A template rendered from inside an `{% autoescape %}` block starts
        // from the environment's setting, as in the reference.
        const saved_ae = self.ae;
        defer {
            self.context = saved_ctx;
            self.self_ns = saved_self;
            self.ae = saved_ae;
        }
        self.self_ns = null;
        self.ae = self.opts.autoescape;

        var frames: std.ArrayList(*Frame) = .empty;
        if (with_context) {
            try frames.appendSlice(self.arena, self.frames.items);
        } else {
            self.context = .{ .map = .{ .pairs = &.{} } };
        }
        try frames.append(self.arena, try self.newFrame());
        const saved = self.swapFrames(frames);
        defer _ = self.swapFrames(saved);

        try self.renderUnit(unit);
    }

    /// `{% import %}` / `{% from … import … %}` — run a template for its
    /// definitions, discard its output, and hand back its namespace.
    fn importModule(self: *Renderer, name_expr: *const Expr, with_context: bool, line: usize) Error!*value.Namespace {
        const name = try self.templateName(try self.eval(name_expr, line), line);
        const unit = try self.requireUnit(name, line);

        const module_frame = try self.newFrame();
        if (with_context) {
            // A snapshot, not a live view: the reference passes the context at
            // import time, so a `{% set %}` after the import is not visible.
            switch (self.context) {
                .map => |m| {
                    try self.charge(m.pairs.len);
                    for (m.pairs) |pr| switch (pr.key) {
                        .string => |k| try module_frame.put(self.arena, k.bytes, pr.value),
                        else => {},
                    };
                },
                .namespace => |ns| {
                    try self.charge(ns.pairs.items.len);
                    for (ns.pairs.items) |pr| switch (pr.key) {
                        .string => |k| try module_frame.put(self.arena, k.bytes, pr.value),
                        else => {},
                    };
                },
                else => {},
            }
            for (self.frames.items) |f| {
                try self.charge(f.count());
                var it = f.iterator();
                while (it.next()) |e| try module_frame.put(self.arena, e.key_ptr.*, e.value_ptr.*);
            }
        }

        var frames: std.ArrayList(*Frame) = .empty;
        try frames.append(self.arena, module_frame);

        const saved_ctx = self.context;
        const saved_module = self.in_module;
        const saved_self = self.self_ns;
        self.context = .{ .map = .{ .pairs = &.{} } };
        self.in_module = true;
        self.self_ns = null;
        const saved_frames = self.swapFrames(frames);

        var aw: std.Io.Writer.Allocating = .init(self.arena);
        var sink: Counting = .{ .inner = &aw.writer, .limit = self.out.limit };
        const saved_out = self.out;
        self.out = &sink;

        const result = self.renderUnit(unit);

        self.out = saved_out;
        _ = self.swapFrames(saved_frames);
        self.context = saved_ctx;
        self.in_module = saved_module;
        self.self_ns = saved_self;
        try result;

        try self.charge(module_frame.count());
        try self.chargeSquare(module_frame.count());
        const ns = try self.arena.create(value.Namespace);
        ns.* = .{};
        var it = module_frame.iterator();
        while (it.next()) |e| try ns.set(self.arena, e.key_ptr.*, e.value_ptr.*);
        return ns;
    }

    // ── macros ─────────────────────────────────────────────────────────────

    fn makeMacro(self: *Renderer, def: *const ast.MacroDef, block_body: ?[]const Node) Error!Value {
        const impl = try self.arena.create(MacroImpl);
        impl.* = .{
            .def = def,
            // The frames are captured by POINTER, so a macro defined before a
            // later `{% set %}` still sees it — which is what the reference
            // does.
            .captured = try self.arena.dupe(*Frame, self.frames.items),
            .keep_context = !self.in_module,
            .chain = self.chain,
            .block_body = block_body,
        };
        return .{ .macro = .{ .name = def.name, .impl = impl } };
    }

    fn callMacro(self: *Renderer, ref: value.MacroRef, args: filters.Args, line: usize) Error!Value {
        const impl: *const MacroImpl = @ptrCast(@alignCast(ref.impl));
        const def = impl.def;

        if (self.call_depth >= self.opts.max_call_depth)
            return self.fail(line, "macro/loop recursion deeper than {d} — '{s}'", .{ self.opts.max_call_depth, ref.name }, error.TooDeep);
        self.call_depth += 1;
        defer self.call_depth -= 1;

        const supplied_caller = self.pending_caller;
        self.pending_caller = null;
        if (supplied_caller != null and !def.uses_caller and impl.block_body == null)
            return self.fail(line, "macro '{s}' does not use caller(), so it cannot take a {{% call %}} body", .{ref.name}, error.BadCall);

        const frames = try self.framesFrom(impl.captured);
        const params_frame = frames.items[frames.items.len - 1];
        if (impl.block) |b| try self.block_stack.append(self.arena, b);

        const saved_ctx = self.context;
        const saved_chain = self.chain;
        const saved_prelude = self.prelude;
        const saved_self = self.self_ns;
        const saved_ae = self.ae;
        if (!def.in_autoescape_region) self.ae = self.opts.autoescape;
        if (!impl.keep_context) self.context = .{ .map = .{ .pairs = &.{} } };
        self.chain = impl.chain;
        self.prelude = false;
        self.self_ns = null;
        const saved_frames = self.swapFrames(frames);
        defer {
            _ = self.swapFrames(saved_frames);
            if (impl.block != null) _ = self.block_stack.pop();
            self.context = saved_ctx;
            self.chain = saved_chain;
            self.prelude = saved_prelude;
            self.self_ns = saved_self;
            self.ae = saved_ae;
        }

        if (impl.block_body == null) try self.bindMacroArgs(def, params_frame, args, ref.name, line);
        if (supplied_caller) |c| try params_frame.put(self.arena, "caller", c);

        var aw: std.Io.Writer.Allocating = .init(self.arena);
        var sink: Counting = .{ .inner = &aw.writer, .limit = self.out.limit, .written = self.out.written };
        const saved_out = self.out;
        self.out = &sink;
        const body = impl.block_body orelse def.body;
        const result = self.renderNodes(body);
        self.out = saved_out;
        self.out.written = sink.written;
        try result;

        return .{ .string = .{ .bytes = aw.written(), .safe = saved_ae } };
    }

    fn bindMacroArgs(
        self: *Renderer,
        def: *const ast.MacroDef,
        frame: *Frame,
        args: filters.Args,
        name: []const u8,
        line: usize,
    ) Error!void {
        const used_kw = try self.arena.alloc(bool, args.kw.len);
        @memset(used_kw, false);

        for (def.params, 0..) |p, i| {
            var bound: ?Value = null;
            if (i < args.pos.len) {
                bound = args.pos[i];
            } else {
                for (args.kw, 0..) |k, ki| {
                    if (std.mem.eql(u8, k.name, p.name)) {
                        bound = k.value;
                        used_kw[ki] = true;
                        break;
                    }
                }
            }
            if (bound == null and p.default != null) bound = try self.eval(p.default.?, line);
            // A parameter with no argument and no default is undefined, not an
            // error — the reference renders it as empty under its default
            // policy rather than refusing the call.
            try frame.put(self.arena, p.name, bound orelse .{ .undef = .{ .name = p.name } });
        }

        if (args.pos.len > def.params.len) {
            if (!def.catch_varargs)
                return self.fail(line, "macro '{s}' takes at most {d} positional argument(s)", .{ name, def.params.len }, error.BadCall);
            try frame.put(self.arena, "varargs", .{ .tuple = args.pos[def.params.len..] });
        } else if (def.catch_varargs) {
            try frame.put(self.arena, "varargs", .{ .tuple = &.{} });
        }

        var extra: std.ArrayList(value.Pair) = .empty;
        for (args.kw, 0..) |k, ki| {
            if (used_kw[ki]) continue;
            try extra.append(self.arena, .{ .key = Value.str(k.name), .value = k.value });
        }
        if (extra.items.len != 0 and !def.catch_kwargs)
            return self.fail(line, "macro '{s}' got an unexpected keyword argument '{s}'", .{ name, extra.items[0].key.string.bytes }, error.BadCall);
        if (def.catch_kwargs) try frame.put(self.arena, "kwargs", .{ .map = .{ .pairs = extra.items } });
    }

    fn renderCallBlock(self: *Renderer, c: ast.CallBlock) Error!void {
        const caller_macro = try self.makeMacro(&c.caller, null);
        const saved = self.pending_caller;
        self.pending_caller = caller_macro;
        defer self.pending_caller = saved;
        const v = try self.eval(c.call, c.line);
        try self.emit(v, c.line);
    }

    /// The text of `body` as a value, passed through `filter`. The body has a
    /// scope of its own, which the filter's arguments still see.
    fn captureBlock(self: *Renderer, body: []const Node, filter: ?*const Expr) Error!Value {
        try self.pushFrame();
        defer self.pop();
        var aw: std.Io.Writer.Allocating = .init(self.arena);
        var sub: Counting = .{ .inner = &aw.writer, .limit = self.out.limit };
        const saved = self.out;
        self.out = &sub;
        const result = self.renderNodes(body);
        self.out = saved;
        try result;
        const text: Value = .{ .string = .{ .bytes = aw.written(), .safe = self.ae } };
        return if (filter) |f| self.evalWithBlockInput(f, text) else text;
    }

    fn evalWithBlockInput(self: *Renderer, chain: *const Expr, input: Value) Error!Value {
        const saved = self.block_input;
        self.block_input = input;
        defer self.block_input = saved;
        return self.eval(chain, 0);
    }

    fn renderFor(self: *Renderer, f: ast.For) Error!void {
        const seq_val = try self.eval(f.iterable, 0);
        if (seq_val == .undef and self.opts.undefined_policy == .strict)
            return self.fail(0, "'{s}' is undefined", .{seq_val.undef.name}, error.UndefinedValue);
        // Verified against the reference: its default `Undefined` iterates as
        // EMPTY rather than raising, unlike attribute access on it.
        const raw: []const Value = if (seq_val == .undef) &.{} else try value.iterate(self.arena, seq_val);
        // A list is walked as it is; a string's characters and a mapping's keys
        // are built first.
        if (seq_val == .string or seq_val == .map or seq_val == .namespace) try self.charge(raw.len);

        try self.pushFrame();
        defer self.pop();

        var items: []const Value = raw;
        if (f.cond) |c| {
            var kept: std.ArrayList(Value) = .empty;
            for (raw) |item| {
                try self.charge(1);
                try self.bindTarget(f.target, item);
                if (try self.truthy(c, 0)) try kept.append(self.arena, item);
            }
            items = kept.items;
        }

        if (items.len == 0) {
            try self.renderNodes(f.empty);
            return;
        }
        try self.runLoop(f, items, 0);
    }

    /// One level of a loop. `depth` is non-zero only for a `recursive` loop
    /// re-entered through `loop()`.
    fn runLoop(self: *Renderer, f: ast.For, items: []const Value, depth: usize) Error!void {
        const loop = try self.arena.create(value.Loop);
        loop.* = .{ .items = items, .depth0 = depth };
        // A recursive loop value remembers its own body, so `loop(...)` and a
        // copy of it (`{% set outer = loop %}`) re-enter the loop it came from,
        // not whichever one is innermost where it is called.
        if (f.recursive) {
            const rec = try self.arena.create(RecursiveLoop);
            rec.* = .{
                .def = f,
                .captured = try self.arena.dupe(*Frame, self.frames.items),
                .keep_context = !self.in_module,
                .ae = self.ae,
                .chain = self.chain,
                .prelude = self.prelude,
            };
            loop.rec = rec;
        }
        try self.define("loop", .{ .loop = loop });

        for (items, 0..) |item, i| {
            try self.charge(1);
            loop.index0 = i;
            try self.bindTarget(f.target, item);
            try self.renderNodes(f.body);
        }
    }

    /// `{{ loop(children) }}` inside a `{% for … recursive %}` body.
    fn recurseLoop(self: *Renderer, l: *value.Loop, args: filters.Args, line: usize) Error!Value {
        const rec_def: *const RecursiveLoop = @ptrCast(@alignCast(l.rec orelse
            return self.fail(line, "loop() is only callable inside a `{{% for … recursive %}}` body", .{}, error.NotCallable)));
        if (args.pos.len != 1) return self.fail(line, "loop() takes exactly one sequence", .{}, error.BadCall);
        if (self.call_depth >= self.opts.max_call_depth)
            return self.fail(line, "recursive loop deeper than {d}", .{self.opts.max_call_depth}, error.TooDeep);
        self.call_depth += 1;
        defer self.call_depth -= 1;

        const items = try value.iterate(self.arena, args.pos[0]);
        if (args.pos[0] != .list and args.pos[0] != .tuple) try self.charge(items.len);
        // Everything that can fail with `try` comes BEFORE `self.out` points at
        // the stack sink below: a host function may catch this error (`Ctx.call`)
        // and the render goes on, so `out` must never be left dangling.
        // The body runs in the scope the loop stands in, not in the caller's.
        const frames = try self.framesFrom(rec_def.captured);
        const saved_ctx = self.context;
        const saved_ae = self.ae;
        const saved_self = self.self_ns;
        const saved_chain = self.chain;
        const saved_prelude = self.prelude;
        if (!rec_def.keep_context) self.context = .{ .map = .{ .pairs = &.{} } };
        self.ae = rec_def.ae;
        self.chain = rec_def.chain;
        self.prelude = rec_def.prelude;
        self.self_ns = null;
        const saved_frames = self.swapFrames(frames);
        defer {
            _ = self.swapFrames(saved_frames);
            self.context = saved_ctx;
            self.ae = saved_ae;
            self.self_ns = saved_self;
            self.chain = saved_chain;
            self.prelude = saved_prelude;
        }

        var aw: std.Io.Writer.Allocating = .init(self.arena);
        var sink: Counting = .{ .inner = &aw.writer, .limit = self.out.limit, .written = self.out.written };
        const saved_out = self.out;
        self.out = &sink;

        const result = if (items.len == 0)
            self.renderNodes(rec_def.def.empty)
        else
            self.runLoop(rec_def.def, items, l.depth0 + 1);

        self.out = saved_out;
        self.out.written = sink.written;
        try result;
        return .{ .string = .{ .bytes = aw.written(), .safe = self.ae } };
    }

    fn bindTarget(self: *Renderer, t: ast.Target, item: Value) Error!void {
        switch (t) {
            .name => |n| try self.define(n, item),
            .tuple => |names| {
                const parts = value.iterate(self.arena, item) catch return error.TypeMismatch;
                if (parts.len != names.len) return error.BadArgument;
                for (names, parts) |n, p| try self.define(n, p);
            },
            .attr => return error.BadArgument,
        }
    }

    fn assign(self: *Renderer, t: ast.Target, v: Value, line: usize) Error!void {
        switch (t) {
            .name, .tuple => try self.bindTarget(t, v),
            .attr => |a| {
                const obj = self.resolve(a.object);
                if (obj != .namespace)
                    return self.fail(line, "`{s}.{s} = …` needs `{s}` to be a namespace()", .{ a.object, a.name, a.object }, error.TypeMismatch);
                try obj.namespace.set(self.arena, a.name, v);
            },
        }
    }

    fn emit(self: *Renderer, v: Value, line: usize) Error!void {
        if (v == .undef) {
            if (self.opts.undefined_policy == .strict)
                return self.fail(line, "'{s}' is undefined", .{v.undef.name}, error.UndefinedValue);
            return;
        }
        if (!self.ae or (v == .string and v.string.safe)) {
            // A plain string needs no formatting at all — write it straight
            // through, the same short-circuit `value.strAlloc` already takes,
            // instead of copying it into a throwaway arena buffer first.
            if (v == .string) {
                try self.chargeBytes(v.string.bytes.len);
                return self.out.writeAll(v.string.bytes);
            }
            var aw: std.Io.Writer.Allocating = .init(self.arena);
            try value.strTo(&aw.writer, v);
            try self.chargeBytes(aw.written().len);
            return self.out.writeAll(aw.written());
        }
        var raw: std.Io.Writer.Allocating = .init(self.arena);
        try value.strTo(&raw.writer, v);
        var esc: std.Io.Writer.Allocating = .init(self.arena);
        try value.escapeTo(&esc.writer, raw.written());
        try self.chargeBytes(esc.written().len);
        try self.out.writeAll(esc.written());
    }

    fn truthy(self: *Renderer, e: *const Expr, line: usize) Error!bool {
        const v = try self.eval(e, line);
        if (v == .undef and self.opts.undefined_policy == .strict)
            return self.fail(line, "'{s}' is undefined", .{v.undef.name}, error.UndefinedValue);
        return v.truthy();
    }

    // ── expressions ─────────────────────────────────────────────────────────

    fn eval(self: *Renderer, e: *const Expr, line: usize) Error!Value {
        try self.charge(1);
        switch (e.*) {
            .literal => |v| return v,
            .name => |n| {
                if (self.block_input) |bi| {
                    if (std.mem.eql(u8, n, ast.filter_block_input.name)) return bi;
                }
                return self.resolve(n);
            },
            .list => |items| {
                const out = try self.arena.alloc(Value, items.len);
                for (items, 0..) |it, i| out[i] = try self.eval(it, line);
                return .{ .list = out };
            },
            .tuple => |items| {
                const out = try self.arena.alloc(Value, items.len);
                for (items, 0..) |it, i| out[i] = try self.eval(it, line);
                return .{ .tuple = out };
            },
            .dict => |entries| {
                const pairs = try self.arena.alloc(value.Pair, entries.len);
                for (entries, 0..) |en, i| {
                    pairs[i] = .{ .key = try self.eval(en.key, line), .value = try self.eval(en.value, line) };
                }
                return .{ .map = .{ .pairs = pairs } };
            },
            .getattr => |g| {
                const obj = try self.eval(g.obj, line);
                return self.getAttr(obj, g.name, line);
            },
            .getitem => |g| {
                const obj = try self.eval(g.obj, line);
                const idx = try self.eval(g.index, line);
                return self.getItem(obj, idx, line);
            },
            .slice => |s| return self.evalSlice(s, line),
            .binop => |b| {
                const lhs = try self.eval(b.lhs, line);
                const rhs = try self.eval(b.rhs, line);
                if (b.op == .concat) {
                    try self.chargeDeep(lhs, false);
                    try self.chargeDeep(rhs, false);
                    const joined = try value.concat(self.arena, &.{ lhs, rhs }, self.ae);
                    try self.chargeShallow(joined);
                    return joined;
                }
                if (b.op == .mul) {
                    // The size is known before the copy is made.
                    try self.chargeRepeat(lhs, rhs);
                    return value.binary(self.arena, b.op, lhs, rhs) catch |err| return self.opError(line, err);
                }
                const res = value.binary(self.arena, b.op, lhs, rhs) catch |err| return self.opError(line, err);
                try self.chargeShallow(res);
                return res;
            },
            .neg => |inner| {
                const v = try self.eval(inner, line);
                return switch (v) {
                    .integer => |i| .{ .integer = std.math.negate(i) catch return error.OutOfRange },
                    .float => |f| .{ .float = -f },
                    .boolean => |b| .{ .integer = if (b) -1 else 0 },
                    .undef => self.fail(line, "'{s}' is undefined", .{v.undef.name}, error.UndefinedValue),
                    else => error.TypeMismatch,
                };
            },
            .pos => |inner| {
                const v = try self.eval(inner, line);
                return switch (v) {
                    .integer, .float => v,
                    .boolean => |b| .{ .integer = @intFromBool(b) },
                    else => error.TypeMismatch,
                };
            },
            .not => |inner| return .{ .boolean = !(try self.truthy(inner, line)) },
            .compare => |c| {
                var left = try self.eval(c.first, line);
                for (c.links) |lnk| {
                    const right = try self.eval(lnk.right, line);
                    try self.chargeCompare(lnk.op, left, right);
                    const ok = value.compare(lnk.op, left, right) catch |err| return self.opError(line, err);
                    if (!ok) return .{ .boolean = false };
                    left = right;
                }
                return .{ .boolean = true };
            },
            .logical => |l| {
                // Python semantics: the operand is the result, not a bool.
                const lhs = try self.eval(l.lhs, line);
                const lhs_true = blk: {
                    if (lhs == .undef and self.opts.undefined_policy == .strict)
                        return self.fail(line, "'{s}' is undefined", .{lhs.undef.name}, error.UndefinedValue);
                    break :blk lhs.truthy();
                };
                if (l.op == .@"and") return if (!lhs_true) lhs else self.eval(l.rhs, line);
                return if (lhs_true) lhs else self.eval(l.rhs, line);
            },
            .cond => |c| {
                if (try self.truthy(c.cond, line)) return self.eval(c.then, line);
                if (c.otherwise) |o| return self.eval(o, line);
                return .{ .undef = .{ .name = "the else-less conditional expression" } };
            },
            .filter => |f| {
                const input = try self.eval(f.input, f.line);
                const args = try self.evalArgs(f.args, f.line);
                return self.applyFilter(f.name, input, args, f.line);
            },
            .do_test => |t| {
                const input = try self.eval(t.input, t.line);
                const args = try self.evalArgs(t.args, t.line);
                const fn_ptr = self.lookup.test_fn(self.lookup.ctx, t.name) orelse
                    return self.fail(t.line, "unknown test '{s}'", .{t.name}, error.UnknownFilter);
                try self.chargeTest(t.name, input, args);
                var ctx = self.filterCtx();
                const mark = self.diagMark();
                const res = fn_ptr(&ctx, input, args) catch |err| return self.opError(t.line, err);
                self.diagRestore(mark);
                return .{ .boolean = if (t.negated) !res else res };
            },
            .call => |c| return self.evalCall(c),
            .method => |m| {
                // `super.super()`: the receiver chain is `super` itself.
                if (m.args.positional.len == 0 and m.args.keyword.len == 0 and m.args.star == null and m.args.dstar == null and std.mem.eql(u8, m.name, "super") and
                    self.block_stack.items.len != 0)
                {
                    if (superDepth(m.obj)) |d| return self.doSuperN(d + 1, m.line);
                }
                const pending = self.pending_caller;
                self.pending_caller = null;
                const obj = try self.eval(m.obj, m.line);
                const args = try self.evalArgs(m.args, m.line);
                self.pending_caller = pending;
                return self.callMethod(obj, m.name, args, m.line);
            },
        }
    }

    /// `'x' * n` and `[x] * n`: charge the result before it is built. A product
    /// past the caps in `value.zig` is left for them to refuse.
    fn chargeRepeat(self: *Renderer, a: Value, b: Value) Error!void {
        if (!self.limited) return;
        const seq_v, const times_v = if (a == .string or a == .list or a == .tuple) .{ a, b } else .{ b, a };
        const times: u64 = switch (times_v) {
            .integer => |i| if (i > 0) @intCast(i) else 0,
            .boolean => |t| @intFromBool(t),
            else => return,
        };
        switch (seq_v) {
            .string => |s| {
                const total = @as(u64, s.bytes.len) *| times;
                if (total <= value.max_alloc) try self.charge(total / 64);
            },
            .list, .tuple => |items| {
                const total = @as(u64, items.len) *| times;
                if (total <= value.max_items) try self.charge(total);
            },
            else => {},
        }
    }

    /// Comparisons walk their operands; a number or a mismatched pair ends at once.
    fn chargeCompare(self: *Renderer, op: value.CmpOp, a: Value, b: Value) Error!void {
        if (!self.limited) return;
        if (op == .in or op == .not_in) {
            try self.chargeDeep(b, false);
            return self.chargeDeep(a, false);
        }
        const walked = switch (a) {
            .string => b == .string,
            .list, .tuple => b == .list or b == .tuple,
            .map, .namespace => b == .map or b == .namespace,
            else => false,
        };
        if (!walked) return;
        try self.chargeDeep(a, true);
        try self.chargeDeep(b, true);
    }

    /// Type tests look at the value's kind only; the others walk it.
    fn chargeTest(self: *Renderer, name: []const u8, input: Value, args: filters.Args) Error!void {
        if (!self.limited) return;
        const constant = [_][]const u8{ "defined", "undefined", "none", "boolean", "true", "false", "integer", "float", "number", "string", "mapping", "sequence", "iterable", "escaped", "even", "odd", "divisibleby", "callable", "sameas" };
        for (constant) |c| if (std.mem.eql(u8, name, c)) return;
        try self.chargeDeep(input, true);
        for (args.pos) |a| try self.chargeDeep(a, true);
        for (args.kw) |k| try self.chargeDeep(k.value, true);
    }

    /// How many `super` links a receiver chain `super.super…` has; null when
    /// it is anything else (a user variable named `super` included is not
    /// told apart here: inside a block `super` is the block reference).
    fn superDepth(e: *const Expr) ?usize {
        return switch (e.*) {
            .name => |n| if (std.mem.eql(u8, n, "super")) 1 else null,
            .getattr => |g| if (std.mem.eql(u8, g.name, "super")) (superDepth(g.obj) orelse return null) + 1 else null,
            else => null,
        };
    }

    /// The diagnostic is empty while a render runs normally and holds the FIRST
    /// failure once one is travelling up. Host code (a function, a filter, a test)
    /// may catch an error from `Ctx.call` and succeed; then the failure it
    /// caught is not the render's, so the state from before the call comes back.
    const DiagMark = struct { len: usize, line: usize };

    fn diagMark(self: *const Renderer) DiagMark {
        return .{ .len = self.diag.len, .line = self.diag.line };
    }

    fn diagRestore(self: *Renderer, m: DiagMark) void {
        self.diag.len = m.len;
        self.diag.line = m.line;
    }

    fn opError(self: *Renderer, line: usize, err: Error) Error {
        if (self.diag.len == 0) self.diag.set(line, "{s}", .{@errorName(err)});
        return err;
    }

    fn evalArgs(self: *Renderer, a: ast.Args, line: usize) Error!filters.Args {
        var pos: std.ArrayList(Value) = .empty;
        for (a.positional) |p| try pos.append(self.arena, try self.eval(p, line));
        if (a.star) |e| {
            const v = try self.eval(e, line);
            // Jinja2 iterates an undefined value as empty; strict raises.
            const items: []const Value = if (v == .undef and self.opts.undefined_policy != .strict)
                &.{}
            else
                value.iterate(self.arena, v) catch |err| switch (err) {
                    error.OutOfMemory => return err,
                    else => return self.fail(line, "value after * must be an iterable", .{}, error.BadCall),
                };
            try self.charge(items.len);
            try pos.appendSlice(self.arena, items);
        }
        var kw: std.ArrayList(filters.Kwarg) = .empty;
        for (a.keyword) |k| try kw.append(self.arena, .{ .name = k.name, .value = try self.eval(k.value, line) });
        if (a.dstar) |e| {
            const v = try self.eval(e, line);
            if (v != .map) return self.fail(line, "argument after ** must be a mapping", .{}, error.BadCall);
            try self.charge(v.map.pairs.len);
            try self.chargeSquare(v.map.pairs.len);
            for (v.map.pairs) |p| {
                if (p.key != .string) return self.fail(line, "keywords must be strings", .{}, error.BadCall);
                const name = p.key.string.bytes;
                for (kw.items) |k| if (std.mem.eql(u8, k.name, name))
                    return self.fail(line, "got multiple values for keyword argument '{s}'", .{name}, error.BadCall);
                try kw.append(self.arena, .{ .name = name, .value = p.value });
            }
        }
        return .{ .pos = pos.items, .kw = kw.items };
    }

    fn filterCtx(self: *Renderer) filters.Ctx {
        return .{
            .arena = self.arena,
            .autoescape = self.ae,
            .strict = self.opts.undefined_policy == .strict,
            .user = self,
            .callFilter = callFilterThunk,
            .callTest = callTestThunk,
            .hasFilter = hasFilterThunk,
            .hasTest = hasTestThunk,
            .prng = &self.prng,
            .callValue = callValueThunk,
            .setMessage = setMessageThunk,
        };
    }

    fn hasFilterThunk(ctx: *filters.Ctx, name: []const u8) bool {
        const self: *Renderer = @ptrCast(@alignCast(@constCast(ctx.user)));
        return self.lookup.filter(self.lookup.ctx, name) != null;
    }

    fn hasTestThunk(ctx: *filters.Ctx, name: []const u8) bool {
        const self: *Renderer = @ptrCast(@alignCast(@constCast(ctx.user)));
        return self.lookup.test_fn(self.lookup.ctx, name) != null;
    }

    fn callFilterThunk(ctx: *filters.Ctx, name: []const u8, input: Value, args: filters.Args) filters.Error!Value {
        const self: *Renderer = @ptrCast(@alignCast(@constCast(ctx.user)));
        return self.applyFilter(name, input, args, 0) catch |e| narrowError(e);
    }

    fn callTestThunk(ctx: *filters.Ctx, name: []const u8, input: Value, args: filters.Args) filters.Error!bool {
        const self: *Renderer = @ptrCast(@alignCast(@constCast(ctx.user)));
        const fn_ptr = self.lookup.test_fn(self.lookup.ctx, name) orelse return error.BadArgument;
        self.charge(1) catch |e| return narrowError(e);
        self.chargeTest(name, input, args) catch |e| return narrowError(e);
        var sub = self.filterCtx();
        const mark = self.diagMark();
        const res = try fn_ptr(&sub, input, args);
        self.diagRestore(mark);
        return res;
    }

    fn applyFilter(self: *Renderer, name: []const u8, input: Value, args: filters.Args, line: usize) Error!Value {
        const fn_ptr = self.lookup.filter(self.lookup.ctx, name) orelse
            return self.fail(line, "unknown filter '{s}'", .{name}, error.UnknownFilter);
        try self.chargeFilter(name, input, args);
        var ctx = self.filterCtx();
        const mark = self.diagMark();
        const res = fn_ptr(&ctx, input, args) catch |err| {
            if (self.diag.len == 0) self.diag.set(line, "filter '{s}': {s}", .{ name, @errorName(err) });
            return err;
        };
        self.diagRestore(mark);
        try self.chargeShallow(res);
        return res;
    }

    /// One step for the application, then the weight of what the filter is
    /// given. The few that take a container's length or one element of it do
    /// not walk it.
    fn chargeFilter(self: *Renderer, name: []const u8, input: Value, args: filters.Args) Error!void {
        try self.charge(1);
        if (!self.limited) return;
        const shallow = [_][]const u8{ "length", "count", "first", "last", "default", "d", "random" };
        for (shallow) |f| if (std.mem.eql(u8, name, f)) {
            if (input == .string) try self.chargeBytes(input.string.bytes.len);
            return;
        };
        // These two match the items against each other.
        const compares = std.mem.eql(u8, name, "unique") or std.mem.eql(u8, name, "groupby");
        try self.chargeDeep(input, compares);
        try self.chargeArgs(args, true);
    }

    fn evalCall(self: *Renderer, c: anytype) Error!Value {
        // The `{% call %}` body belongs to THIS call, not to a call inside its
        // callee expression or arguments: take it away while those evaluate
        // (`{% call m(i(1)) %}`: `i` must not receive `caller`).
        const pending = self.pending_caller;
        self.pending_caller = null;
        if (c.callee.* == .name) {
            const name = c.callee.name;
            const args = try self.evalArgs(c.args, c.line);
            self.pending_caller = pending;
            if (std.mem.eql(u8, name, "super") and self.block_stack.items.len != 0)
                return self.doSuper(c.line);
            const bound = self.resolve(name);
            // Lookup order is the reference's: locals and the context first,
            // the built-in globals last. A name the template or the context
            // binds to anything shadows a built-in of that name, so
            // `{% set range = 3 %}{{ range(2) }}` is "'int' object is not
            // callable" there and here, not a call of the built-in.
            if (bound == .macro) return self.callMacro(bound.macro, args, c.line);
            if (bound == .gadget) return self.callGadget(bound.gadget, args, c.line);
            if (bound == .loop) return self.recurseLoop(bound.loop, args, c.line);
            if (bound == .function) return self.callFunction(bound.function, args, c.line);
            if (bound != .undef)
                return self.fail(c.line, "'{s}' object ('{s}') is not callable", .{ bound.typeName(), name }, error.NotCallable);
            if (std.mem.eql(u8, name, "loop"))
                return self.fail(c.line, "loop() is only callable inside a `{{% for … recursive %}}` body", .{}, error.NotCallable);
            if (std.mem.eql(u8, name, "range")) return self.globalRange(args, c.line);
            if (std.mem.eql(u8, name, "dict")) return self.globalDict(args);
            if (std.mem.eql(u8, name, "namespace")) return self.globalNamespace(args);
            if (std.mem.eql(u8, name, "cycler")) return self.globalCycler(args, c.line);
            if (std.mem.eql(u8, name, "joiner")) return self.globalJoiner(args, c.line);
            if (std.mem.eql(u8, name, "lipsum")) return self.globalLipsum(args, c.line);
            return self.fail(c.line, "'{s}' is not callable", .{name}, error.NotCallable);
        }
        // Any other callee expression: `fns[0](1)`, `m['f'](1)`, `(f)(1)`.
        const callee = try self.eval(c.callee, c.line);
        const args = try self.evalArgs(c.args, c.line);
        self.pending_caller = pending;
        return self.callValue(callee, args, c.line);
    }

    /// Call a macro or a host function value; anything else is not callable.
    fn callValue(self: *Renderer, callee: Value, args: filters.Args, line: usize) Error!Value {
        switch (callee) {
            .macro => |m| return self.callMacro(m, args, line),
            .function => |f| return self.callFunction(f, args, line),
            .gadget => |g| return self.callGadget(g, args, line),
            .loop => |l| return self.recurseLoop(l, args, line),
            else => return self.fail(line, "'{s}' object is not callable", .{callee.typeName()}, error.NotCallable),
        }
    }

    /// One host-function call. It takes a `call_depth` slot for its duration
    /// (so recursion through `Ctx.call` ends in `TooDeep`) and one of
    /// `max_host_calls`. A `{% call f() %}` body arrives as the keyword
    /// `caller`, as in the reference.
    fn callFunction(self: *Renderer, ref: value.FunctionRef, args0: filters.Args, line: usize) Error!Value {
        const f: *const filters.Function = @ptrCast(@alignCast(ref.impl));
        const supplied_caller = self.pending_caller;
        self.pending_caller = null;
        if (self.host_calls >= self.opts.max_host_calls)
            return self.fail(line, "render exceeded max_host_calls ({d}) at '{s}'", .{ self.opts.max_host_calls, f.name }, error.RenderBudgetExceeded);
        if (self.call_depth >= self.opts.max_call_depth)
            return self.fail(line, "function recursion deeper than {d} — '{s}'", .{ self.opts.max_call_depth, f.name }, error.TooDeep);
        self.host_calls += 1;
        self.call_depth += 1;
        defer self.call_depth -= 1;

        var args = args0;
        if (supplied_caller) |c| {
            for (args0.kw) |k| if (std.mem.eql(u8, k.name, "caller"))
                return self.fail(line, "function '{s}' got multiple values for keyword argument 'caller'", .{f.name}, error.BadCall);
            const kw = try self.arena.alloc(filters.Kwarg, args0.kw.len + 1);
            @memcpy(kw[0..args0.kw.len], args0.kw);
            kw[args0.kw.len] = .{ .name = "caller", .value = c };
            args.kw = kw;
        }

        try self.chargeArgs(args, false);
        self.host_msg_len = 0;
        var ctx = self.filterCtx();
        const mark = self.diagMark();
        const res = f.func(f.user, &ctx, args) catch |err| {
            if (self.diag.len == 0) {
                if (self.host_msg_len != 0)
                    self.diag.set(line, "function '{s}': {s}", .{ f.name, self.host_msg[0..self.host_msg_len] })
                else
                    self.diag.set(line, "function '{s}': {s}", .{ f.name, @errorName(err) });
            }
            return err;
        };
        self.diagRestore(mark);
        try self.chargeShallow(res);
        return res;
    }

    fn callValueThunk(ctx: *filters.Ctx, callee: Value, args: filters.Args) filters.Error!Value {
        const self: *Renderer = @ptrCast(@alignCast(@constCast(ctx.user)));
        self.charge(1) catch |e| return narrowError(e);
        // No `{% call %}` body can be pending here: `evalCall` hands it to the
        // callee before any host code runs, and the callee consumes it.
        return self.callValue(callee, args, 0) catch |e| narrowError(e);
    }

    fn setMessageThunk(ctx: *filters.Ctx, text: []const u8) void {
        const self: *Renderer = @ptrCast(@alignCast(@constCast(ctx.user)));
        const n = @min(text.len, self.host_msg.len);
        @memcpy(self.host_msg[0..n], text[0..n]);
        self.host_msg_len = n;
    }

    /// The renderer's errors that the filter/function ABI has no word for
    /// collapse to `BadArgument`; the diagnostic carries the real reason.
    fn narrowError(e: Error) filters.Error {
        return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.UndefinedValue => error.UndefinedValue,
            error.TypeMismatch => error.TypeMismatch,
            error.DivisionByZero => error.DivisionByZero,
            error.OutOfRange => error.OutOfRange,
            error.BadArgument => error.BadArgument,
            error.Unsupported => error.Unsupported,
            error.HostFailed => error.HostFailed,
            error.TooDeep => error.TooDeep,
            error.RenderBudgetExceeded => error.RenderBudgetExceeded,
            error.NotCallable => error.NotCallable,
            else => error.BadArgument,
        };
    }

    /// `lipsum(n=5, html=True, min=20, max=100)`.
    fn globalLipsum(self: *Renderer, args: filters.Args, line: usize) Error!Value {
        if (args.pos.len > 4) return self.fail(line, "lipsum() takes at most 4 arguments", .{}, error.BadArgument);
        const names = [_][]const u8{ "n", "html", "min", "max" };
        for (args.kw) |k| {
            var ok = false;
            for (names) |kn| {
                if (std.mem.eql(u8, k.name, kn)) ok = true;
            }
            if (!ok) return self.fail(line, "lipsum() got an unexpected keyword '{s}'", .{k.name}, error.BadArgument);
        }
        var ints = [_]i64{ 5, 0, 20, 100 };
        for (names, 0..) |nm, i| {
            if (i == 1) continue;
            if (args.get(i, nm)) |v| ints[i] = try intOf(v);
        }
        const html = if (args.get(1, "html")) |v| v.truthy() else true;
        if (ints[0] < 0 or ints[0] > 1 << 16) return self.fail(line, "lipsum(): n out of range", .{}, error.BadArgument);
        const text = lorem.generate(self.arena, self.prng.random(), @intCast(ints[0]), html, ints[2], ints[3]) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.BadArgument => return self.fail(line, "lipsum(): min must be below max", .{}, error.BadArgument),
        };
        try self.chargeBytes(text.len);
        return .{ .string = .{ .bytes = text, .safe = html } };
    }

    fn globalRange(self: *Renderer, args: filters.Args, line: usize) Error!Value {
        if (args.pos.len == 0 or args.pos.len > 3) return error.BadArgument;
        var start: i64 = 0;
        var stop: i64 = 0;
        var step: i64 = 1;
        const nums = args.pos;
        if (nums.len == 1) {
            stop = try intOf(nums[0]);
        } else {
            start = try intOf(nums[0]);
            stop = try intOf(nums[1]);
            if (nums.len == 3) step = try intOf(nums[2]);
        }
        if (step == 0) return error.BadArgument;
        // `stop - start` is a subtraction of two numbers the template or the
        // context supplied, so it is done in `i128`: `range(-2^63, 2^63-1)`
        // overflows `i64` here and the count never reaches the cap below.
        // (The reference raises `OverflowError` on the same input.)
        const span: i128 = @as(i128, stop) - @as(i128, start);
        const st: i128 = step;
        const wanted: i128 = if (step > 0 and span > 0)
            @divTrunc(span + st - 1, st)
        else if (step < 0 and span < 0)
            @divTrunc(-span - st - 1, -st)
        else
            0;
        if (wanted > value.max_items)
            return self.fail(line, "range() of {d} items exceeds the {d}-item cap", .{ wanted, value.max_items }, error.OutOfRange);
        const count: usize = @intCast(wanted);
        try self.charge(count);
        const out = try self.arena.alloc(Value, count);
        var v = start;
        for (out) |*slot| {
            slot.* = .{ .integer = v };
            // Saturating for the same reason as `pySlice`: the *last* increment
            // walks one step past the final element, and with `start` near an
            // `i64` end and a large `step` that step leaves the range. No
            // earlier increment can, because `count` proves they land inside.
            v +|= step;
        }
        return .{ .list = out };
    }

    fn globalDict(self: *Renderer, args: filters.Args) Error!Value {
        if (args.pos.len != 0) return error.BadArgument;
        try self.charge(args.kw.len);
        const pairs = try self.arena.alloc(value.Pair, args.kw.len);
        for (args.kw, 0..) |k, i| pairs[i] = .{ .key = Value.str(k.name), .value = k.value };
        return .{ .map = .{ .pairs = pairs } };
    }

    /// `cycler(*items)`: needs at least one item (the reference raises
    /// `RuntimeError` otherwise); keyword arguments are not accepted.
    fn globalCycler(self: *Renderer, args: filters.Args, line: usize) Error!Value {
        if (args.kw.len != 0 or args.pos.len == 0)
            return self.fail(line, "cycler() takes at least one positional item and no keywords", .{}, error.BadArgument);
        const g = try self.arena.create(value.Gadget);
        try self.charge(args.pos.len);
        g.* = .{ .kind = .cycler, .items = try self.arena.dupe(Value, args.pos) };
        return .{ .gadget = g };
    }

    /// `joiner(sep=", ")`: `sep` positional or keyword, a string.
    fn globalJoiner(self: *Renderer, args: filters.Args, line: usize) Error!Value {
        if (args.pos.len > 1 or args.kw.len > 1 or (args.pos.len == 1 and args.kw.len == 1))
            return self.fail(line, "joiner() takes one optional argument, sep", .{}, error.BadArgument);
        const g = try self.arena.create(value.Gadget);
        g.* = .{ .kind = .joiner };
        const given: ?Value = if (args.pos.len == 1) args.pos[0] else if (args.kw.len == 1) blk: {
            if (!std.mem.eql(u8, args.kw[0].name, "sep"))
                return self.fail(line, "joiner() got an unexpected keyword '{s}'", .{args.kw[0].name}, error.BadArgument);
            break :blk args.kw[0].value;
        } else null;
        if (given) |s| {
            if (s != .string) return self.fail(line, "joiner(): sep must be a string", .{}, error.TypeMismatch);
            g.sep = s.string;
        }
        return .{ .gadget = g };
    }

    /// Calling a joiner: "" the first time, `sep` afterwards.
    fn callGadget(self: *Renderer, g: *value.Gadget, args: filters.Args, line: usize) Error!Value {
        if (g.kind != .joiner)
            return self.fail(line, "a cycler is not callable; use .next()", .{}, error.NotCallable);
        if (args.pos.len != 0 or args.kw.len != 0)
            return self.fail(line, "a joiner takes no arguments", .{}, error.BadArgument);
        if (!g.used) {
            g.used = true;
            return Value.empty_string;
        }
        return .{ .string = g.sep };
    }

    fn gadgetMethod(self: *Renderer, g: *value.Gadget, name: []const u8, args: filters.Args, line: usize) Error!Value {
        if (g.kind == .cycler and args.pos.len == 0 and args.kw.len == 0) {
            if (std.mem.eql(u8, name, "next")) {
                const cur = g.items[g.pos];
                g.pos = (g.pos + 1) % g.items.len;
                return cur;
            }
            if (std.mem.eql(u8, name, "reset")) {
                g.pos = 0;
                return .none;
            }
        }
        return self.fail(line, "'{s}' objects have no method '{s}' (or it takes no arguments)", .{ Value.typeName(.{ .gadget = g }), name }, error.NotCallable);
    }

    fn globalNamespace(self: *Renderer, args: filters.Args) Error!Value {
        const ns = try self.arena.create(value.Namespace);
        ns.* = .{};
        for (args.pos) |p| {
            const pairs = switch (p) {
                .map => |m| m.pairs,
                else => return error.BadArgument,
            };
            try self.charge(pairs.len);
            try self.chargeSquare(pairs.len);
            for (pairs) |pr| switch (pr.key) {
                .string => |s| try ns.set(self.arena, s.bytes, pr.value),
                else => return error.BadArgument,
            };
        }
        try self.charge(args.kw.len);
        for (args.kw) |k| try ns.set(self.arena, k.name, k.value);
        return .{ .namespace = ns };
    }

    // ── attribute / item / method access ────────────────────────────────────

    fn getAttr(self: *Renderer, obj: Value, name: []const u8, line: usize) Error!Value {
        try self.chargeLookup(obj);
        switch (obj) {
            .undef => return self.fail(line, "'{s}' is undefined, so '.{s}' cannot be read", .{ obj.undef.name, name }, error.UndefinedValue),
            .map => |m| return m.get(name) orelse .{ .undef = .{ .name = name } },
            .namespace => |ns| return ns.get(name) orelse .{ .undef = .{ .name = name } },
            .loop => |l| return self.loopAttr(l, name),
            .macro => |m| return self.macroAttr(m, name),
            .gadget => |g| {
                if (g.kind == .cycler and std.mem.eql(u8, name, "current")) return g.items[g.pos];
                return .{ .undef = .{ .name = name } };
            },
            .tuple => |t| return filters.groupAttr(t, name) orelse .{ .undef = .{ .name = name } },
            else => return .{ .undef = .{ .name = name } },
        }
    }

    fn macroAttr(self: *Renderer, m: value.MacroRef, name: []const u8) Error!Value {
        const impl: *const MacroImpl = @ptrCast(@alignCast(m.impl));
        if (std.mem.eql(u8, name, "name")) return Value.str(m.name);
        if (std.mem.eql(u8, name, "arguments")) {
            const out = try self.arena.alloc(Value, impl.def.params.len);
            for (impl.def.params, 0..) |p, i| out[i] = Value.str(p.name);
            return .{ .tuple = out };
        }
        if (std.mem.eql(u8, name, "catch_varargs")) return .{ .boolean = impl.def.catch_varargs };
        if (std.mem.eql(u8, name, "catch_kwargs")) return .{ .boolean = impl.def.catch_kwargs };
        if (std.mem.eql(u8, name, "caller")) return .{ .boolean = impl.def.uses_caller };
        return .{ .undef = .{ .name = name } };
    }

    fn loopAttr(self: *Renderer, l: *value.Loop, name: []const u8) Error!Value {
        const len = l.items.len;
        if (std.mem.eql(u8, name, "index")) return .{ .integer = @intCast(l.index0 + 1) };
        if (std.mem.eql(u8, name, "index0")) return .{ .integer = @intCast(l.index0) };
        if (std.mem.eql(u8, name, "revindex")) return .{ .integer = @intCast(len - l.index0) };
        if (std.mem.eql(u8, name, "revindex0")) return .{ .integer = @intCast(len - l.index0 - 1) };
        if (std.mem.eql(u8, name, "first")) return .{ .boolean = l.index0 == 0 };
        if (std.mem.eql(u8, name, "last")) return .{ .boolean = l.index0 + 1 == len };
        if (std.mem.eql(u8, name, "length")) return .{ .integer = @intCast(len) };
        if (std.mem.eql(u8, name, "depth")) return .{ .integer = @intCast(l.depth0 + 1) };
        if (std.mem.eql(u8, name, "depth0")) return .{ .integer = @intCast(l.depth0) };
        if (std.mem.eql(u8, name, "previtem"))
            return if (l.index0 == 0) .{ .undef = .{ .name = "previtem" } } else l.items[l.index0 - 1];
        if (std.mem.eql(u8, name, "nextitem"))
            return if (l.index0 + 1 >= len) .{ .undef = .{ .name = "nextitem" } } else l.items[l.index0 + 1];
        _ = self;
        return .{ .undef = .{ .name = name } };
    }

    fn getItem(self: *Renderer, obj: Value, idx: Value, line: usize) Error!Value {
        try self.chargeLookup(obj);
        switch (obj) {
            .undef => return self.fail(line, "'{s}' is undefined, so it cannot be subscripted", .{obj.undef.name}, error.UndefinedValue),
            .list, .tuple => |items| {
                const i = pyIndex(idx, items.len) orelse return .{ .undef = .{ .name = "index" } };
                return items[i];
            },
            .string => |s| {
                try self.charge(s.bytes.len);
                const cs = try value.chars(self.arena, s);
                const i = pyIndex(idx, cs.len) orelse return .{ .undef = .{ .name = "index" } };
                return cs[i];
            },
            .map => |m| {
                for (m.pairs) |p| if (try value.valueEql(p.key, idx)) return p.value;
                return .{ .undef = .{ .name = "key" } };
            },
            .namespace => |ns| {
                for (ns.pairs.items) |p| if (try value.valueEql(p.key, idx)) return p.value;
                return .{ .undef = .{ .name = "key" } };
            },
            .loop => |l| {
                if (idx == .string) return self.loopAttr(l, idx.string.bytes);
                return .{ .undef = .{ .name = "key" } };
            },
            else => return .{ .undef = .{ .name = "item" } },
        }
    }

    fn evalSlice(self: *Renderer, s: anytype, line: usize) Error!Value {
        const obj = try self.eval(s.obj, line);
        const start = if (s.start) |e| try self.eval(e, line) else Value.none;
        const stop = if (s.stop) |e| try self.eval(e, line) else Value.none;
        const step = if (s.step) |e| try self.eval(e, line) else Value.none;
        const items: []const Value = switch (obj) {
            .list, .tuple => |l| l,
            .string => |str| blk: {
                try self.charge(str.bytes.len);
                break :blk try value.chars(self.arena, str);
            },
            .undef => return self.fail(line, "'{s}' is undefined, so it cannot be sliced", .{obj.undef.name}, error.UndefinedValue),
            else => return error.TypeMismatch,
        };
        const picked = try pySlice(self.arena, items, start, stop, step);
        try self.charge(picked.len);
        if (obj == .tuple) return .{ .tuple = picked };
        if (obj == .string) {
            var aw: std.Io.Writer.Allocating = .init(self.arena);
            for (picked) |c| aw.writer.writeAll(c.string.bytes) catch return error.OutOfMemory;
            return .{ .string = .{ .bytes = aw.written(), .safe = obj.string.safe } };
        }
        return .{ .list = picked };
    }

    fn callMethod(self: *Renderer, obj: Value, name: []const u8, args: filters.Args, line: usize) Error!Value {
        // `{% import 'm' as m %}{{ m.hello() }}` — the attribute IS the macro.
        switch (obj) {
            .namespace => |ns| if (ns.get(name)) |v| {
                if (v == .macro) return self.callMacro(v.macro, args, line);
                if (v == .function) return self.callFunction(v.function, args, line);
                if (v == .loop) return self.recurseLoop(v.loop, args, line);
            },
            .map => |m| if (m.get(name)) |v| {
                if (v == .macro) return self.callMacro(v.macro, args, line);
                if (v == .function) return self.callFunction(v.function, args, line);
                if (v == .loop) return self.recurseLoop(v.loop, args, line);
            },
            else => {},
        }
        if (obj == .gadget) return self.gadgetMethod(obj.gadget, name, args, line);
        if (obj == .loop) {
            const l = obj.loop;
            if (std.mem.eql(u8, name, "cycle")) {
                if (args.pos.len == 0) return error.BadArgument;
                return args.pos[l.index0 % args.pos.len];
            }
            if (std.mem.eql(u8, name, "changed")) {
                const prev = l.last_changed;
                try self.chargeArgs(args, true);
                const now = try self.arena.dupe(Value, args.pos);
                l.last_changed = now;
                if (prev == null) return .{ .boolean = true };
                if (prev.?.len != now.len) return .{ .boolean = true };
                for (prev.?, now) |a, b| if (!try value.valueEql(a, b)) return .{ .boolean = true };
                return .{ .boolean = false };
            }
        }
        // A list method compares the receiver's items; the others look at the
        // receiver once (a string) or at a mapping's entries.
        switch (obj) {
            .list, .tuple => try self.chargeDeep(obj, true),
            else => try self.chargeShallow(obj),
        }
        try self.chargeArgs(args, true);
        const res = filters.callMethod(self.arena, obj, name, args, self.ae) catch |err| switch (err) {
            error.Unsupported => return self.fail(line, "'{s}' objects have no method '{s}' in this module (see SPEC.md)", .{ obj.typeName(), name }, error.NotCallable),
            else => |other| return other,
        };
        try self.chargeShallow(res);
        return res;
    }
};

fn intOf(v: Value) Error!i64 {
    return switch (v) {
        .integer => |i| i,
        .boolean => |b| @intFromBool(b),
        // `range(1e300)` and `[1,2,3][1.0e300:]` reach here. The reference
        // refuses a float in either position (`TypeError`, which `getitem`
        // turns into Undefined for the slice); this module truncates integral
        // floats but names the out-of-range case instead of trapping.
        .float => |f| filters.intFromFloatChecked(f),
        else => error.BadArgument,
    };
}

/// Python's negative-index rule; null when out of range (which the caller turns
/// into undefined, as the reference does).
fn pyIndex(idx: Value, len: usize) ?usize {
    const i: i64 = switch (idx) {
        .integer => |n| n,
        .boolean => |b| @intFromBool(b),
        else => return null,
    };
    const l: i64 = @intCast(len);
    const eff = if (i < 0) i + l else i;
    if (eff < 0 or eff >= l) return null;
    return @intCast(eff);
}

fn clampIndex(i: i64, len: i64) i64 {
    const eff = if (i < 0) i + len else i;
    return @max(0, @min(eff, len));
}

fn pySlice(
    arena: std.mem.Allocator,
    items: []const Value,
    start_v: Value,
    stop_v: Value,
    step_v: Value,
) Error![]const Value {
    const len: i64 = @intCast(items.len);
    const step: i64 = if (step_v == .none) 1 else try intOf(step_v);
    if (step == 0) return error.BadArgument;

    var out: std.ArrayList(Value) = .empty;
    if (step > 0) {
        const start = if (start_v == .none) 0 else clampIndex(try intOf(start_v), len);
        const stop = if (stop_v == .none) len else clampIndex(try intOf(stop_v), len);
        var i = start;
        // Saturating, not wrapping: `step` comes from the template or the
        // context, and `i += 9223372036854775807` overflows `i64` after the
        // first element. Saturating reproduces the reference exactly, because
        // an index past the end ends the walk either way — Jinja2 3.1.6 renders
        // `[1,2,3][::9223372036854775807]` as `[1]` and `[1,2,3][1::…]` as `[2]`.
        while (i < stop) : (i +|= step) try out.append(arena, items[@intCast(i)]);
    } else {
        const start = if (start_v == .none) len - 1 else blk: {
            const raw = try intOf(start_v);
            const eff = if (raw < 0) raw + len else raw;
            break :blk @min(eff, len - 1);
        };
        const stop = if (stop_v == .none) @as(i64, -1) else blk: {
            const raw = try intOf(stop_v);
            const eff = if (raw < 0) raw + len else raw;
            break :blk @max(eff, -1);
        };
        var i = start;
        // Plain `+=` is safe here, unlike the forward branch: `i` enters at
        // `<= len - 1` and the body breaks as soon as it goes negative, so
        // `i + step` never leaves `i64` for any `step`.
        while (i > stop) : (i += step) {
            if (i < 0 or i >= len) break;
            try out.append(arena, items[@intCast(i)]);
        }
    }
    return out.items;
}
