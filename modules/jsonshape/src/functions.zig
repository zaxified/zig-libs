// SPDX-License-Identifier: MIT
//! Custom JSONPath functions (RFC 9535 §2.4 extension point; theory/jsonpath
//! `Registry`, serde_json_path `#[function]`): the public types and the checks
//! on a registry. The parser's type checking and the evaluator's calls are in
//! `root.zig`, next to the five built-in functions.
//!
//! The RFC's type system (§2.4.1): a function takes `ValueType` (a JSON value
//! or Nothing), `LogicalType` (true or false) or `NodesType` (a nodelist)
//! parameters and returns one of them. `compileWith` checks every call of a
//! custom function against its signature by §2.4.3 when the path is compiled,
//! so a call that passes is well-typed and the evaluator never converts.
//!
//! What a function cannot do: it gets its arguments by value or as a `const`
//! slice, no handle on the document, the query or the evaluator, so it cannot
//! re-enter the query; its result is checked against its declared type, its
//! node list against `max_matches`; the evaluator charges work for every call
//! and every node handed over, and bounds the nesting of calls. What it can:
//! run for as long as it likes (the work budget cannot preempt it) and misuse
//! the pointers inside a `std.json.Value` it was handed (a `std.json.Value`
//! holds mutable containers; mutating the document from a function is outside
//! the contract, as is returning memory that does not outlive the query).
//!
//! Provenance: original work of the zig-libs authors (MIT).

const std = @import("std");

/// RFC 9535 §2.4.1 types.
pub const FnType = enum { value, logical, nodes };

/// An argument or a result. `value` null is Nothing (RFC "no value"), distinct
/// from a JSON `null`; `nodes` is a nodelist in document order of the query
/// that produced it (arguments), or what the function selects (results).
pub const FnValue = union(FnType) {
    value: ?std.json.Value,
    logical: bool,
    nodes: []const std.json.Value,
};

/// What a function may fail with. `Failed` surfaces as `Error.FunctionFailed`
/// from the query, never as a quiet false: a function that cannot answer says so.
pub const FnError = error{ OutOfMemory, Failed };

/// What a call gets besides its arguments.
pub const FnEnv = struct {
    /// The allocator the query was given: memory for a result string or a result
    /// node list comes from here and stays valid for the rest of the query.
    a: std.mem.Allocator,
};

pub const CallFn = *const fn (ctx: ?*anyopaque, env: *FnEnv, args: []const FnValue) FnError!FnValue;

pub const Function = struct {
    /// RFC 9535 `function-name`: a lower-case letter, then lower-case letters,
    /// digits and `_`. Not one of the built-ins (`length`, `count`, `match`,
    /// `search`, `value`).
    name: []const u8,
    params: []const FnType = &.{},
    result: FnType,
    /// Passed to `call` unchanged; owned by the caller, which keeps it alive for
    /// as long as a path compiled with this function is queried.
    ctx: ?*anyopaque = null,
    call: CallFn,
};

/// Most parameters a function may declare.
pub const MAX_FN_PARAMS = 8;
/// Most functions one `compileWith` call takes.
pub const MAX_FUNCTIONS = 256;
/// Longest function name.
pub const MAX_FN_NAME = 64;

pub const builtin_names = [_][]const u8{ "length", "count", "match", "search", "value" };

/// RFC 9535 `function-name`.
pub fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > MAX_FN_NAME) return false;
    if (!std.ascii.isLower(name[0])) return false;
    for (name[1..]) |c| if (!(std.ascii.isLower(c) or std.ascii.isDigit(c) or c == '_')) return false;
    return true;
}

/// True when `fns` can be registered: every name valid, none a built-in, no
/// two alike, at most `MAX_FUNCTIONS` functions of at most `MAX_FN_PARAMS`
/// parameters each.
pub fn validate(fns: []const Function) bool {
    if (fns.len > MAX_FUNCTIONS) return false;
    for (fns, 0..) |f, i| {
        if (!validName(f.name) or f.params.len > MAX_FN_PARAMS) return false;
        for (builtin_names) |b| if (std.mem.eql(u8, f.name, b)) return false;
        for (fns[0..i]) |g| if (std.mem.eql(u8, f.name, g.name)) return false;
    }
    return true;
}

/// The function called `name`, or null.
pub fn find(fns: []const Function, name: []const u8) ?*const Function {
    for (fns) |*f| if (std.mem.eql(u8, f.name, name)) return f;
    return null;
}
