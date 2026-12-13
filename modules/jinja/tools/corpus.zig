// SPDX-License-Identifier: MIT
//! The conformance corpus: templates + contexts, rendered by Python Jinja2 and
//! by this module, and compared byte for byte.
//!
//! It is deliberately weighted towards the parts that are easy to get subtly
//! wrong and hard to notice — whitespace control combinations, `loop` inside
//! nested loops, `{% set %}` scoping in a loop body, floor division and modulo
//! on negatives, filter argument evaluation, and autoescape interacting with
//! `|safe` — rather than towards the parts a smoke test already covers.
//!
//! ## Why this lives in `tools/` and not in `src/`
//!
//! This table is the input half of an instrument that runs a foreign peer, and
//! `build.zig`'s interop mechanism gives a `tools/` program exactly one view of
//! the module: its published root. Keeping the corpus in `src/` would therefore
//! have meant exporting a 350-case test table from the library's public API so
//! that an out-of-tree program could see it — growing what every consumer gets
//! in order to serve a test. The corpus goes where the instrument that consumes
//! it is instead.
//!
//! Nothing is lost to the module: `tools/interop.zig` renders this table with
//! Python Jinja2 and captures every case — inputs *and* reference output — into
//! `src/testdata/golden.json`, and `src/reference_replay_test.zig` replays that
//! file hermetically. Adding a case here covers it in both, once re-captured;
//! until then the replay test simply keeps asserting the cases it has, and
//! `zig build interop-jinja` reports the corpus/fixture difference.

const std = @import("std");

/// An extra template the case's loader can serve, so composition tags have
/// something to name.
pub const Tpl = struct {
    name: []const u8,
    source: []const u8,
};

pub const Case = struct {
    name: []const u8,
    template: []const u8,
    /// The loader's contents. Zig builds a `MapLoader`; the reference driver
    /// builds a `DictLoader` from the same table.
    templates: []const Tpl = &.{},
    /// The render context, as JSON (so the Python side gets it verbatim).
    context: []const u8 = "{}",
    autoescape: bool = false,
    /// `true` selects `StrictUndefined` on the Python side and `.strict` here;
    /// `false` selects the reference's default `Undefined` and `.lenient`.
    strict: bool = false,
    trim_blocks: bool = false,
    lstrip_blocks: bool = false,
    keep_trailing_newline: bool = false,
    /// The reference is expected to raise. We then require that we fail too —
    /// with any error, since the exception *types* are Python's, not ours.
    expect_error: bool = false,
    /// Register the fixed set of host functions (`h_echo`, `h_safe`, ... and a
    /// replacement `lipsum`) on both sides: `reference.py` as `env.globals`
    /// entries, `src/conform.zig` through `Environment.addFunction`.
    host: bool = false,
};

pub const cases = [_]Case{
    // ── literal text, comments ──────────────────────────────────────────────
    .{ .name = "plain_text", .template = "hello world" },
    .{ .name = "text_with_braces", .template = "a { b } c {not-a-tag} d" },
    .{ .name = "comment_removed", .template = "a{# nothing #}b" },
    .{ .name = "comment_multiline", .template = "a{# one\ntwo #}b" },
    .{ .name = "trailing_newline_dropped", .template = "line\n" },
    .{ .name = "trailing_newline_kept", .template = "line\n", .keep_trailing_newline = true },
    .{ .name = "crlf_trailing_dropped", .template = "line\r\n" },

    // ── output of every scalar kind ─────────────────────────────────────────
    .{ .name = "out_string", .template = "{{ s }}", .context = "{\"s\": \"hi\"}" },
    .{ .name = "out_int", .template = "{{ n }}", .context = "{\"n\": 42}" },
    .{ .name = "out_negative_int", .template = "{{ n }}", .context = "{\"n\": -7}" },
    .{ .name = "out_true", .template = "{{ true }}|{{ True }}|{{ false }}" },
    .{ .name = "out_none", .template = "[{{ none }}]|[{{ None }}]" },
    .{ .name = "out_float_integral", .template = "{{ 1.0 }}|{{ 3.0 }}|{{ -2.0 }}" },
    .{ .name = "out_float_repr", .template = "{{ 0.1 }}|{{ 1.5 }}|{{ 2 / 3 }}" },
    .{ .name = "out_float_exponent", .template = "{{ 1e16 }}|{{ 1e15 }}|{{ 1e-5 }}|{{ 1e-4 }}" },
    .{ .name = "out_float_big", .template = "{{ 1e100 }}|{{ 1.5e-8 }}" },
    .{ .name = "out_list_repr", .template = "{{ [1, 'a', true, none] }}" },
    .{ .name = "out_dict_repr", .template = "{{ {'a': 1, 'b': [2, 3]} }}" },
    .{ .name = "out_nested_repr", .template = "{{ d }}", .context = "{\"d\": {\"k\": [\"a\", 1.5, null]}}" },
    .{ .name = "out_str_repr_quotes", .template = "{{ [\"it's\", 'say \"hi\"', 'a\\nb'] }}" },

    // ── arithmetic, the negative-operand corners ────────────────────────────
    .{ .name = "arith_basic", .template = "{{ 1 + 2 }}|{{ 5 - 8 }}|{{ 3 * 4 }}" },
    .{ .name = "true_division_is_float", .template = "{{ 4 / 2 }}|{{ 7 / 2 }}|{{ -7 / 2 }}" },
    .{ .name = "floordiv_negatives", .template = "{{ 7 // 2 }}|{{ -7 // 2 }}|{{ 7 // -2 }}|{{ -7 // -2 }}" },
    .{ .name = "mod_negatives", .template = "{{ 7 % 2 }}|{{ -7 % 2 }}|{{ 7 % -2 }}|{{ -7 % -2 }}" },
    .{ .name = "mod_float", .template = "{{ 7.5 % 2 }}|{{ -7.5 % 2 }}" },
    .{ .name = "floordiv_float", .template = "{{ 7.5 // 2 }}|{{ -7.5 // 2 }}" },
    .{ .name = "power", .template = "{{ 2 ** 10 }}|{{ 2 ** 0 }}|{{ 2 ** -1 }}" },
    .{ .name = "unary_minus_binds_after_pow", .template = "{{ -2 ** 2 }}" },
    .{ .name = "precedence_mixed", .template = "{{ 1 + 2 * 3 - 4 / 2 }}" },
    .{ .name = "string_concat_plus", .template = "{{ 'a' + 'b' }}" },
    .{ .name = "tilde_concat_mixed", .template = "{{ 'n=' ~ 5 ~ '/' ~ true }}" },
    .{ .name = "string_repeat", .template = "{{ '-' * 5 }}|{{ 3 * 'ab' }}" },
    .{ .name = "list_concat_repeat", .template = "{{ [1] + [2, 3] }}|{{ [0] * 3 }}" },
    .{ .name = "div_by_zero_errors", .template = "{{ 1 / 0 }}", .expect_error = true },
    .{ .name = "mod_by_zero_errors", .template = "{{ 1 % 0 }}", .expect_error = true },
    // `**` is the third division-by-zero, and the one that does not look like
    // one: Python raises `ZeroDivisionError("zero to a negative power")` rather
    // than producing `inf`, for an integer base, a float base, and `-0.0` alike.
    // We used to render `inf` (audit BD-07).
    .{ .name = "pow_zero_to_negative_errors", .template = "{{ 0 ** -1 }}", .expect_error = true },
    .{ .name = "pow_zero_to_negative_float_base_errors", .template = "{{ 0.0 ** -1 }}", .expect_error = true },
    .{ .name = "pow_zero_to_negative_float_exponent_errors", .template = "{{ 0 ** -0.5 }}", .expect_error = true },
    .{ .name = "pow_negative_zero_to_negative_errors", .template = "{{ -0.0 ** -1 }}", .expect_error = true },
    // The neighbours that must keep working, so the guard cannot be a blanket
    // refusal of a zero base: exponent zero (including `-0.0`) is 1, and a
    // non-zero base to a negative power is still the float path.
    .{ .name = "pow_zero_base_non_negative", .template = "{{ 0 ** 0 }}|{{ 0.0 ** 0 }}|{{ 0 ** 3 }}|{{ 0.0 ** -0.0 }}|{{ 2 ** -2 }}|{{ 0.5 ** -2 }}" },

    // ── comparison and logic ────────────────────────────────────────────────
    .{ .name = "compare_ops", .template = "{{ 1 < 2 }}|{{ 2 <= 2 }}|{{ 3 > 4 }}|{{ 3 >= 3 }}|{{ 1 == 1.0 }}|{{ 'a' != 'b' }}" },
    .{ .name = "compare_chained", .template = "{{ 1 < 2 < 3 }}|{{ 1 < 3 < 2 }}|{{ 3 > 2 > 1 }}" },
    .{ .name = "compare_strings", .template = "{{ 'abc' < 'abd' }}|{{ 'B' < 'a' }}" },
    .{ .name = "compare_lists", .template = "{{ [1, 2] < [1, 3] }}|{{ [1] < [1, 0] }}" },
    .{ .name = "logic_returns_operand", .template = "[{{ 0 or 'x' }}]|[{{ '' or none }}]|[{{ 1 and 2 }}]|[{{ 0 and 2 }}]" },
    .{ .name = "not_binds_looser_than_compare", .template = "{{ not 1 == 2 }}" },
    .{ .name = "in_operator", .template = "{{ 2 in [1,2,3] }}|{{ 'ell' in 'hello' }}|{{ 'a' in {'a': 1} }}|{{ 5 not in [1] }}" },
    .{ .name = "conditional_expression", .template = "{{ 'yes' if 1 else 'no' }}|{{ 'yes' if 0 else 'no' }}" },
    .{ .name = "conditional_nested", .template = "{{ 'a' if n > 5 else 'b' if n > 2 else 'c' }}", .context = "{\"n\": 4}" },
    .{ .name = "compare_mismatched_types_errors", .template = "{{ 1 < 'a' }}", .expect_error = true },

    // ── indexing, slicing, attributes ───────────────────────────────────────
    .{ .name = "attribute_access", .template = "{{ d.a.b }}", .context = "{\"d\": {\"a\": {\"b\": 7}}}" },
    .{ .name = "subscript_string_key", .template = "{{ d['a'] }}", .context = "{\"d\": {\"a\": 1}}" },
    .{ .name = "subscript_int", .template = "{{ l[0] }}|{{ l[-1] }}", .context = "{\"l\": [10, 20, 30]}" },
    .{ .name = "dot_integer_index", .template = "{{ l.1 }}", .context = "{\"l\": [10, 20, 30]}" },
    .{ .name = "string_index", .template = "{{ s[0] }}|{{ s[-1] }}", .context = "{\"s\": \"hello\"}" },
    .{ .name = "slice_basic", .template = "{{ l[1:3] }}|{{ l[:2] }}|{{ l[2:] }}", .context = "{\"l\": [0,1,2,3,4]}" },
    .{ .name = "slice_negative_and_step", .template = "{{ l[-2:] }}|{{ l[::2] }}|{{ l[::-1] }}", .context = "{\"l\": [0,1,2,3,4]}" },
    .{ .name = "slice_string", .template = "{{ s[1:4] }}|{{ s[::-1] }}", .context = "{\"s\": \"abcdef\"}" },
    .{ .name = "missing_key_is_undefined", .template = "[{{ d.nope }}]", .context = "{\"d\": {}}" },
    .{ .name = "index_out_of_range_is_undefined", .template = "[{{ l[9] }}]", .context = "{\"l\": [1]}" },

    // ── literals ────────────────────────────────────────────────────────────
    .{ .name = "list_literal", .template = "{{ [1, 2, 3]|join('-') }}" },
    .{ .name = "dict_literal_trailing_close", .template = "{{ {'a': 1}['a'] }}" },
    .{ .name = "adjacent_string_literals", .template = "{{ 'foo' 'bar' }}" },
    .{ .name = "string_escapes", .template = "{{ 'a\\tb\\nc' }}|{{ \"q\\\"q\" }}" },
    .{ .name = "number_forms", .template = "{{ 0x1f }}|{{ 0o17 }}|{{ 0b101 }}|{{ 1_000 }}|{{ 1.5e2 }}" },

    // ── filters ─────────────────────────────────────────────────────────────
    .{ .name = "filter_upper_lower", .template = "{{ 'MiXed'|upper }}|{{ 'MiXed'|lower }}" },
    .{ .name = "filter_capitalize_title", .template = "{{ 'hello world'|capitalize }}|{{ 'hello world'|title }}" },
    .{ .name = "filter_trim", .template = "[{{ '  pad  '|trim }}]|[{{ 'xxhixx'|trim('x') }}]" },
    .{ .name = "filter_length_count", .template = "{{ [1,2,3]|length }}|{{ 'abc'|count }}|{{ {'a':1}|length }}" },
    .{ .name = "filter_join_attribute", .template = "{{ rows|join(', ', attribute='n') }}", .context = "{\"rows\": [{\"n\": 1}, {\"n\": 2}]}" },
    .{ .name = "filter_join_plain", .template = "{{ ['a','b']|join }}|{{ [1,2]|join('+') }}" },
    .{ .name = "filter_replace", .template = "{{ 'aaa'|replace('a','b') }}|{{ 'aaa'|replace('a','b',2) }}" },
    // An empty `old` matches at every gap — `count` clips from the left, and an
    // empty input still gets the one insertion. We returned the input unchanged
    // (audit BD-06).
    .{ .name = "filter_replace_empty_old", .template = "{{ 'abc'|replace('','X') }}|{{ ''|replace('','X') }}|{{ 'abc'|replace('','X',2) }}|{{ 'abc'|replace('','X',0) }}|{{ 'abc'|replace('','X',-1) }}" },
    // The gaps are between CODEPOINTS, not bytes — two characters, three gaps.
    .{ .name = "filter_replace_empty_old_unicode", .template = "{{ 'áb'|replace('','X') }}|{{ 'ěš'.replace('','-') }}" },
    .{ .name = "filter_default", .template = "[{{ missing|default('D') }}]|[{{ ''|default('D') }}]|[{{ ''|default('D', true) }}]" },
    .{ .name = "filter_default_short", .template = "{{ nope|d(5) }}" },
    .{ .name = "filter_int_float", .template = "{{ '42'|int }}|{{ 'x'|int }}|{{ 'x'|int(9) }}|{{ '1.9'|int }}|{{ 3.9|int }}|{{ '2.5'|float }}|{{ 'x'|float(1.5) }}" },
    .{ .name = "filter_abs_round", .template = "{{ -3|abs }}|{{ 2.5|round }}|{{ 3.5|round }}|{{ 2.675|round(2) }}|{{ 2.1|round(0,'ceil') }}|{{ 2.9|round(0,'floor') }}" },
    .{ .name = "filter_round_ties_and_precision", .template = "{{ 0.5|round }}|{{ 1.5|round }}|{{ -2.5|round }}|{{ 1.005|round(2) }}|{{ 2.345|round(2) }}|{{ 0.078125|round(5) }}|{{ 1234|round(-2) }}|{{ 1250|round(-2) }}" },
    .{ .name = "filter_first_last_list", .template = "{{ 'abc'|list }}|{{ [1,2,3]|first }}|{{ [1,2,3]|last }}" },
    .{ .name = "filter_reverse", .template = "{{ [1,2,3]|reverse|list }}|{{ 'abc'|reverse }}" },
    .{ .name = "filter_sort_default_is_case_insensitive", .template = "{{ ['b','A','c']|sort|join(',') }}" },
    .{ .name = "filter_sort_case_sensitive", .template = "{{ ['b','A','c']|sort(case_sensitive=true)|join(',') }}" },
    .{ .name = "filter_sort_reverse_attribute", .template = "{{ rows|sort(reverse=true, attribute='n')|map(attribute='n')|join(',') }}", .context = "{\"rows\": [{\"n\": 2}, {\"n\": 3}, {\"n\": 1}]}" },
    .{ .name = "filter_min_max", .template = "{{ [3,1,2]|min }}|{{ [3,1,2]|max }}|{{ ['b','A']|min }}" },
    .{ .name = "filter_sum", .template = "{{ [1,2,3]|sum }}|{{ rows|sum(attribute='n') }}|{{ []|sum }}", .context = "{\"rows\": [{\"n\": 1}, {\"n\": 2}]}" },
    .{ .name = "filter_unique", .template = "{{ ['a','A','b','a']|unique|join(',') }}|{{ ['a','A','b']|unique(true)|join(',') }}" },
    .{ .name = "filter_batch", .template = "{{ [1,2,3,4,5]|batch(2)|list }}|{{ [1,2,3]|batch(2, 0)|list }}" },
    .{ .name = "filter_slice", .template = "{{ [1,2,3,4,5]|slice(3)|list }}" },
    .{ .name = "filter_indent", .template = "[{{ 'a\\nb\\nc'|indent(2) }}]" },
    .{ .name = "filter_indent_first", .template = "[{{ 'a\\nb'|indent(2, true) }}]" },
    .{ .name = "filter_center", .template = "[{{ 'ab'|center(7) }}]" },
    .{ .name = "filter_truncate", .template = "{{ 'the quick brown fox jumps'|truncate(12) }}|{{ 'the quick brown fox jumps'|truncate(12, true) }}" },
    .{ .name = "filter_wordcount", .template = "{{ 'a b  c\\nd'|wordcount }}" },
    .{ .name = "filter_striptags", .template = "{{ '<b>bold</b>  and &amp; more'|striptags }}" },
    .{ .name = "filter_string", .template = "{{ 42|string + '!' }}" },
    .{ .name = "filter_items", .template = "{{ d|items|list }}", .context = "{\"d\": {\"b\": 1, \"a\": 2}}" },
    .{ .name = "filter_dictsort", .template = "{{ d|dictsort }}|{{ d|dictsort(by='value') }}", .context = "{\"d\": {\"b\": 1, \"A\": 2}}" },
    .{ .name = "filter_map_name", .template = "{{ ['a','b']|map('upper')|join(',') }}" },
    .{ .name = "filter_map_attribute", .template = "{{ rows|map(attribute='n')|join(',') }}", .context = "{\"rows\": [{\"n\": 1}, {\"n\": 2}]}" },
    .{ .name = "filter_select_reject", .template = "{{ [1,2,3,4]|select('odd')|list }}|{{ [1,2,3,4]|reject('odd')|list }}" },
    .{ .name = "filter_select_truthy", .template = "{{ [0,1,'',2]|select|list }}" },
    .{ .name = "filter_selectattr", .template = "{{ rows|selectattr('ok')|map(attribute='n')|join(',') }}", .context = "{\"rows\": [{\"n\": 1, \"ok\": true}, {\"n\": 2, \"ok\": false}]}" },
    .{ .name = "filter_selectattr_test", .template = "{{ rows|selectattr('n','gt',1)|map(attribute='n')|join(',') }}", .context = "{\"rows\": [{\"n\": 1}, {\"n\": 2}, {\"n\": 3}]}" },
    .{ .name = "filter_rejectattr", .template = "{{ rows|rejectattr('n','eq',2)|map(attribute='n')|join(',') }}", .context = "{\"rows\": [{\"n\": 1}, {\"n\": 2}]}" },
    .{ .name = "filter_chain", .template = "{{ '  Hello  '|trim|lower|replace('l','L') }}" },
    .{ .name = "filter_urlencode", .template = "{{ 'a b/c?d=e'|urlencode }}" },
    .{ .name = "filter_tojson_scalars", .template = "{{ d|tojson }}", .context = "{\"d\": {\"b\": 1, \"a\": \"x\", \"c\": [true, null, 1.5]}}" },
    .{ .name = "filter_tojson_escapes", .template = "{{ s|tojson }}", .context = "{\"s\": \"<a>&'\\\"\\n\"}" },
    .{ .name = "filter_tojson_indent", .template = "{{ d|tojson(2) }}", .context = "{\"d\": {\"a\": [1, 2]}}" },
    .{ .name = "filter_arg_evaluation_order", .template = "{{ 'x'|replace(a, b) }}", .context = "{\"a\": \"x\", \"b\": \"y\"}" },
    .{ .name = "filter_on_expression", .template = "{{ (1 + 2)|string }}" },

    // ── tests ───────────────────────────────────────────────────────────────
    .{ .name = "test_defined_undefined", .template = "{{ a is defined }}|{{ b is defined }}|{{ b is undefined }}", .context = "{\"a\": 1}" },
    .{ .name = "test_none", .template = "{{ n is none }}|{{ n is not none }}|{{ x is none }}", .context = "{\"n\": null, \"x\": 1}" },
    .{ .name = "test_types", .template = "{{ 1 is integer }}|{{ 1.0 is float }}|{{ 1 is number }}|{{ 'a' is string }}|{{ [1] is sequence }}|{{ {'a':1} is mapping }}|{{ true is boolean }}" },
    .{ .name = "test_even_odd_divisibleby", .template = "{{ 4 is even }}|{{ 4 is odd }}|{{ 9 is divisibleby(3) }}|{{ 9 is divisibleby 4 }}" },
    .{ .name = "test_comparison_tests", .template = "{{ 1 is eq 1 }}|{{ 1 is equalto(2) }}|{{ 3 is gt 2 }}|{{ 3 is le 3 }}" },
    .{ .name = "test_in", .template = "{{ 2 is in([1,2]) }}|{{ 'z' is in 'abc' }}" },
    .{ .name = "test_upper_lower", .template = "{{ 'AB' is upper }}|{{ 'Ab' is upper }}|{{ 'ab' is lower }}" },
    .{ .name = "test_negated_in_condition", .template = "{% if x is not defined %}no{% else %}yes{% endif %}" },

    // ── if ──────────────────────────────────────────────────────────────────
    .{ .name = "if_elif_else", .template = "{% if n > 5 %}big{% elif n > 2 %}mid{% else %}small{% endif %}", .context = "{\"n\": 3}" },
    .{ .name = "if_falsey_values", .template = "{% if [] %}a{% endif %}{% if {} %}b{% endif %}{% if '' %}c{% endif %}{% if 0 %}d{% endif %}{% if none %}e{% endif %}-" },
    .{ .name = "if_nested", .template = "{% if a %}{% if b %}ab{% else %}a{% endif %}{% endif %}", .context = "{\"a\": true, \"b\": false}" },

    // ── for and the loop object ─────────────────────────────────────────────
    .{ .name = "for_basic", .template = "{% for x in l %}{{ x }},{% endfor %}", .context = "{\"l\": [1,2,3]}" },
    .{ .name = "for_else_empty", .template = "{% for x in l %}{{ x }}{% else %}none{% endfor %}", .context = "{\"l\": []}" },
    .{ .name = "for_over_dict_yields_keys", .template = "{% for k in d %}{{ k }},{% endfor %}", .context = "{\"d\": {\"b\": 1, \"a\": 2}}" },
    .{ .name = "for_over_items_unpack", .template = "{% for k, v in d.items() %}{{ k }}={{ v }};{% endfor %}", .context = "{\"d\": {\"b\": 1, \"a\": 2}}" },
    .{ .name = "for_over_string", .template = "{% for c in 'abc' %}[{{ c }}]{% endfor %}" },
    .{ .name = "for_loop_fields", .template = "{% for x in l %}{{ loop.index }}/{{ loop.index0 }}/{{ loop.revindex }}/{{ loop.revindex0 }}/{{ loop.first }}/{{ loop.last }}/{{ loop.length }} {% endfor %}", .context = "{\"l\": [\"a\",\"b\",\"c\"]}" },
    .{ .name = "for_loop_previtem_nextitem", .template = "{% for x in l %}[{{ loop.previtem|default('-') }}<{{ x }}>{{ loop.nextitem|default('-') }}]{% endfor %}", .context = "{\"l\": [1,2,3]}" },
    .{ .name = "for_loop_cycle", .template = "{% for x in l %}{{ loop.cycle('odd','even') }} {% endfor %}", .context = "{\"l\": [1,2,3,4,5]}" },
    .{ .name = "for_loop_changed", .template = "{% for x in l %}{{ loop.changed(x) }} {% endfor %}", .context = "{\"l\": [1,1,2,2,1]}" },
    .{ .name = "for_nested_loop_shadows", .template = "{% for a in outer %}{% for b in inner %}{{ a }}{{ b }}:{{ loop.index }}/{{ loop.length }} {% endfor %}|{% endfor %}", .context = "{\"outer\": [\"x\",\"y\"], \"inner\": [1,2]}" },
    .{ .name = "for_nested_outer_loop_saved", .template = "{% for a in outer %}{% set ol = loop %}{% for b in inner %}{{ ol.index }}.{{ loop.index }} {% endfor %}{% endfor %}", .context = "{\"outer\": [\"x\",\"y\"], \"inner\": [1,2]}" },
    .{ .name = "for_filtered_length", .template = "{% for x in l if x is odd %}{{ x }}:{{ loop.index }}/{{ loop.length }} {% endfor %}", .context = "{\"l\": [1,2,3,4,5]}" },
    .{ .name = "for_filtered_else", .template = "{% for x in l if x > 10 %}{{ x }}{% else %}none{% endfor %}", .context = "{\"l\": [1,2]}" },
    .{ .name = "for_over_range", .template = "{% for i in range(3) %}{{ i }}{% endfor %}|{% for i in range(2, 8, 3) %}{{ i }}{% endfor %}|{% for i in range(3, 0, -1) %}{{ i }}{% endfor %}" },
    .{ .name = "for_over_undefined_is_empty_lenient", .template = "[{% for x in nope %}{{ x }}{% endfor %}]" },
    .{ .name = "for_over_undefined_errors_strict", .template = "{% for x in nope %}{{ x }}{% endfor %}", .strict = true, .expect_error = true },

    // ── set and scoping ─────────────────────────────────────────────────────
    .{ .name = "set_basic", .template = "{% set x = 5 %}{{ x }}" },
    .{ .name = "set_tuple", .template = "{% set a, b = [1, 2] %}{{ a }}{{ b }}" },
    .{ .name = "set_in_if_leaks", .template = "{% set x = 1 %}{% if true %}{% set x = 2 %}{% endif %}{{ x }}" },
    .{ .name = "set_in_for_does_not_leak", .template = "{% set t = 0 %}{% for x in [1,2,3] %}{% set t = t + x %}{% endfor %}{{ t }}" },
    .{ .name = "set_in_for_visible_within_loop", .template = "{% for x in [1,2,3] %}{% set t = x * 2 %}{{ t }}{% endfor %}" },
    .{ .name = "namespace_survives_loop", .template = "{% set ns = namespace(total=0) %}{% for x in [1,2,3] %}{% set ns.total = ns.total + x %}{% endfor %}{{ ns.total }}" },
    .{ .name = "set_block", .template = "{% set greeting %}hi {{ name }}{% endset %}[{{ greeting }}]", .context = "{\"name\": \"bob\"}" },
    .{ .name = "set_block_filtered", .template = "{% set g | upper %}hi{% endset %}[{{ g }}]" },
    .{ .name = "with_scope", .template = "{% with a = 1 %}{{ a }}{% endwith %}[{{ a|default('gone') }}]" },
    .{ .name = "filter_block", .template = "{% filter upper %}quiet{% endfilter %}" },
    .{ .name = "loop_var_does_not_leak", .template = "{% for x in [1] %}{% endfor %}[{{ x|default('gone') }}]" },

    // ── raw ─────────────────────────────────────────────────────────────────
    .{ .name = "raw_block", .template = "{% raw %}{{ not_a_var }} {% if %}{% endraw %}" },
    .{ .name = "raw_with_whitespace_control", .template = "a  {%- raw -%}  {{x}}  {%- endraw -%}  b" },

    // ── whitespace control ──────────────────────────────────────────────────
    .{ .name = "ws_dash_left", .template = "a   {%- if true %}b{% endif %}" },
    .{ .name = "ws_dash_right", .template = "{% if true -%}   b{% endif %}" },
    .{ .name = "ws_dash_both", .template = "a\n  {%- if true -%}  \n b\n  {%- endif -%}  \nc" },
    .{ .name = "ws_output_dash", .template = "a   {{- 'x' -}}   b" },
    .{ .name = "ws_comment_dash", .template = "a   {#- c -#}   b" },
    .{ .name = "ws_trim_blocks", .template = "{% if true %}\nline\n{% endif %}\ntail", .trim_blocks = true },
    .{ .name = "ws_trim_blocks_off", .template = "{% if true %}\nline\n{% endif %}\ntail" },
    .{ .name = "ws_lstrip_blocks", .template = "x\n    {% if true %}\n  body\n    {% endif %}\ny", .lstrip_blocks = true },
    .{ .name = "ws_both_options", .template = "x\n    {% if true %}\n  body\n    {% endif %}\ny", .trim_blocks = true, .lstrip_blocks = true },
    .{ .name = "ws_plus_defeats_trim", .template = "{% if true +%}\nline\n{% endif %}", .trim_blocks = true },
    .{ .name = "ws_lstrip_not_for_output_tags", .template = "x\n    {{ 1 }}\ny", .lstrip_blocks = true, .trim_blocks = true },
    .{ .name = "ws_dash_beats_options", .template = "x\n    {%- if true -%}\nbody\n{%- endif %}\ny", .trim_blocks = true, .lstrip_blocks = true },
    .{ .name = "ws_realistic_config", .template = "interface {{ i }}\n{%- for v in vlans %}\n vlan {{ v }}\n{%- endfor %}\n!\n", .context = "{\"i\": \"Gi0/1\", \"vlans\": [10, 20]}" },
    .{ .name = "ws_loop_trim_blocks", .template = "{% for v in l %}\n{{ v }}\n{% endfor %}", .context = "{\"l\": [1,2]}", .trim_blocks = true, .lstrip_blocks = true },

    // ── undefined behaviour ─────────────────────────────────────────────────
    .{ .name = "undefined_renders_empty_lenient", .template = "[{{ missing }}]" },
    .{ .name = "undefined_is_falsey_lenient", .template = "{% if missing %}yes{% else %}no{% endif %}" },
    .{ .name = "undefined_attribute_errors_lenient", .template = "{{ missing.attr }}", .expect_error = true },
    .{ .name = "undefined_arithmetic_errors_lenient", .template = "{{ missing + 1 }}", .expect_error = true },
    .{ .name = "undefined_iteration_is_empty_lenient", .template = "[{{ missing|list }}]" },
    .{ .name = "undefined_default_filter_lenient", .template = "{{ missing|default('ok') }}" },
    .{ .name = "strict_output_errors", .template = "[{{ missing }}]", .strict = true, .expect_error = true },
    .{ .name = "strict_if_errors", .template = "{% if missing %}a{% endif %}", .strict = true, .expect_error = true },
    .{ .name = "strict_defined_test_still_works", .template = "{{ missing is defined }}|{{ missing is undefined }}", .strict = true },
    .{ .name = "strict_default_filter_still_works", .template = "{{ missing|default('ok') }}", .strict = true },
    .{ .name = "strict_present_value_fine", .template = "{{ a }}", .context = "{\"a\": 1}", .strict = true },

    // ── autoescape ──────────────────────────────────────────────────────────
    .{ .name = "escape_off_passes_through", .template = "{{ s }}", .context = "{\"s\": \"<b>&'\\\"\"}" },
    .{ .name = "escape_on_escapes", .template = "{{ s }}", .context = "{\"s\": \"<b>&'\\\"\"}", .autoescape = true },
    .{ .name = "escape_on_safe", .template = "{{ s|safe }}", .context = "{\"s\": \"<b>\"}", .autoescape = true },
    .{ .name = "escape_filter_when_off", .template = "{{ s|escape }}", .context = "{\"s\": \"<b>\"}" },
    .{ .name = "escape_safe_then_escape_is_noop", .template = "{{ s|safe|escape }}", .context = "{\"s\": \"<b>\"}", .autoescape = true },
    .{ .name = "escape_forceescape_double", .template = "{{ s|safe|forceescape }}", .context = "{\"s\": \"<b>\"}", .autoescape = true },
    .{ .name = "escape_markup_concat", .template = "{{ (s|safe) ~ t }}", .context = "{\"s\": \"<b>\", \"t\": \"<i>\"}", .autoescape = true },
    .{ .name = "escape_markup_add", .template = "{{ (s|safe) + t }}", .context = "{\"s\": \"<b>\", \"t\": \"<i>\"}", .autoescape = true },
    .{ .name = "escape_join_escapes_items", .template = "{{ l|join('<>') }}", .context = "{\"l\": [\"<a>\", \"<b>\"]}", .autoescape = true },
    .{ .name = "escape_upper_preserves_markup", .template = "{{ s|safe|upper }}", .context = "{\"s\": \"<b>x\"}", .autoescape = true },
    .{ .name = "escape_non_string_values", .template = "{{ l }}", .context = "{\"l\": [\"<a>\"]}", .autoescape = true },
    .{ .name = "escape_set_block_is_markup", .template = "{% set b %}{{ s }}{% endset %}{{ b }}", .context = "{\"s\": \"<b>\"}", .autoescape = true },
    .{ .name = "escape_tojson_is_safe", .template = "{{ d|tojson }}", .context = "{\"d\": {\"k\": \"<v>\"}}", .autoescape = true },
    .{ .name = "escape_xmlattr", .template = "<a{{ d|xmlattr }}>", .context = "{\"d\": {\"href\": \"a&b\", \"n\": null}}", .autoescape = true },

    // ── W2 re-audit 2026-09-02 ──────────────────────────────────────────────
    //
    // Every one of these was a divergence the module carried silently, found
    // by reading the reference's own source rather than the module's tests.
    // They live in the corpus, not in a hand-written expectation, so the live
    // Jinja2 run is what judges them.
    .{ .name = "truncate_no_space_keeps_prefix", .template = "{{ 'https://example.com/averylongpath'|truncate(20) }}" },
    .{ .name = "truncate_no_space_short", .template = "{{ 'abcdefghijklmnop'|truncate(10) }}" },
    .{ .name = "truncate_no_space_empty_end", .template = "{{ 'aaaaaaaaaaaaaaaaaa'|truncate(12, false, '') }}" },
    .{ .name = "int_base_zero_binary", .template = "{{ '0b101'|int(0, 0) }}" },
    .{ .name = "int_base_zero_octal", .template = "{{ '0o17'|int(0, 0) }}" },
    .{ .name = "int_base_zero_hex", .template = "{{ '0x1f'|int(0, 0) }}" },
    .{ .name = "wordcount_punctuation_splits", .template = "{{ 'a-b-c'|wordcount }}" },
    .{ .name = "wordcount_dotted", .template = "{{ 'foo.bar'|wordcount }}" },
    .{ .name = "wordcount_underscore_is_one_word", .template = "{{ 'a_b'|wordcount }}" },
    .{ .name = "striptags_unterminated_lt_is_text", .template = "{{ 'a<b'|striptags }}" },
    .{ .name = "urlencode_map_space_is_plus", .template = "{{ d|urlencode }}", .context = "{\"d\": {\"k\": \"a b\"}}" },
    .{ .name = "urlencode_map_key_space_is_plus", .template = "{{ d|urlencode }}", .context = "{\"d\": {\"a b\": \"c\"}}" },
    .{ .name = "urlencode_map_slash_is_encoded", .template = "{{ d|urlencode }}", .context = "{\"d\": {\"k\": \"a/b\"}}" },
    .{ .name = "urlencode_string_keeps_percent20", .template = "{{ 'a b'|urlencode }}" },

    // ── autoescape × argument-taking filters (audit F1/F8, W2-18) ───────────
    //
    // The hole the audit named: the autoescape section above crossed `safe`
    // with argument-*less* filters only, and every argument-taking filter case
    // used plain alphanumeric input with autoescape off. Both halves of that
    // product have to be covered, because the markup bit is an input to the
    // escaping decision and the argument is the thing that gets escaped — a
    // filter that re-marks its result as markup while splicing its argument in
    // raw is an autoescape bypass, and `{% filter %}` / `{% set %}` bodies are
    // markup by construction, so it needs no `|safe` anywhere.
    //
    // Every argument here carries `<`, `>`, `&`, `"` and `'`. The reference's
    // rule (`do_replace` + markupsafe's `Markup.replace`) is: the result is
    // markup iff some operand is markup, and every operand that is not markup
    // is escaped on the way in — `new` is escaped, `old` never is.
    .{ .name = "escape_replace_filter_block", .template = "{% filter replace('x', evil) %}q x q{% endfilter %}", .context = "{\"evil\": \"<script>a&b'\\\"</script>\"}", .autoescape = true },
    .{ .name = "escape_replace_set_block", .template = "{% set b %}q x q{% endset %}{{ b|replace('x', evil) }}", .context = "{\"evil\": \"<script>a&b'\\\"</script>\"}", .autoescape = true },
    .{ .name = "escape_replace_filter_block_count", .template = "{% filter replace('x', evil, 1) %}q x x q{% endfilter %}", .context = "{\"evil\": \"<i>&'\\\"</i>\"}", .autoescape = true },
    .{
        .name = "escape_replace_markup_matrix",
        .template = "{{ (s|safe)|replace('x', evil) }}|{{ s|replace('x', evil) }}|{{ s|replace('x', evil|safe) }}|{{ (s|safe)|replace('x', evil|safe) }}",
        .context = "{\"s\": \"q x q\", \"evil\": \"<i>&'\\\"</i>\"}",
        .autoescape = true,
    },
    .{
        .name = "escape_replace_markup_old_is_not_escaped",
        .template = "{{ (h|safe)|replace('<b>','Y') }}|{{ h|replace(t|safe,'Y') }}|{{ h|replace('<b>', evil|safe) }}",
        .context = "{\"h\": \"<b>x</b>\", \"t\": \"<b>\", \"evil\": \"<i>\"}",
        .autoescape = true,
    },
    .{
        .name = "escape_replace_method_matrix",
        .template = "{{ (s|safe).replace('x', evil) }}|{{ s.replace('x', evil) }}|{{ s.replace('x', evil|safe) }}|{{ (s|safe).replace('x', evil|safe) }}",
        .context = "{\"s\": \"q x q\", \"evil\": \"<i>&'\\\"</i>\"}",
        .autoescape = true,
    },
    // The method is markupsafe's `Markup.replace`, not `do_replace`: it escapes
    // `new` because the RECEIVER is markup, whatever `autoescape` says.
    .{
        .name = "escape_off_replace_method_markup_receiver",
        .template = "{{ (s|safe).replace('x', evil) }}|{{ s.replace('x', evil) }}",
        .context = "{\"s\": \"q x q\", \"evil\": \"<i>&'\\\"</i>\"}",
    },
    // The empty-`old` splice crossed with the markup matrix (audit BD-06). The
    // third column is the load-bearing one: `old` being markup makes `do_replace`
    // ESCAPE the input first, so the gaps are counted over `a&lt;b` — five
    // characters, six insertions — not over the three characters of `a<b`.
    .{
        .name = "escape_replace_empty_old_markup_matrix",
        .template = "{{ s|replace('', evil) }}|{{ (s|safe)|replace('', evil) }}|{{ s|replace(''|safe, evil) }}|{{ (s|safe).replace('', evil) }}",
        .context = "{\"s\": \"a<b\", \"evil\": \"<i>&'\\\"</i>\"}",
        .autoescape = true,
    },
    .{
        .name = "escape_replace_non_string_argument",
        .template = "{{ (s|safe)|replace('x', n) }}|{{ (s|safe)|replace('x', l) }}|{{ (s|safe)|replace('x', none) }}",
        .context = "{\"s\": \"q x q\", \"n\": 5, \"l\": [\"<a>\"]}",
        .autoescape = true,
    },
    .{
        .name = "escape_replace_through_map",
        .template = "{{ [s|safe]|map('replace','x',evil)|list|join('') }}",
        .context = "{\"s\": \"q x q\", \"evil\": \"<i>&'\\\"</i>\"}",
        .autoescape = true,
    },
    // `indent`'s string `width` IS spliced raw into a markup result — see the
    // comment on `fIndent`. That is the reference's behaviour, pinned here so a
    // future "fix" that diverges from it shows up as a corpus failure rather
    // than as a silent difference from the only oracle this module has.
    .{
        .name = "escape_indent_string_width_splices_raw",
        .template = "{% filter indent(evil, true) %}q{% endfilter %}|{{ h|indent(evil, true) }}",
        .context = "{\"h\": \"a\\nb\", \"evil\": \"<i>&'\\\"</i>\"}",
        .autoescape = true,
    },
    // Arguments that are *not* spliced: `trim`/`strip` use theirs as a cut set,
    // `removeprefix` only ever returns a substring of its input.
    .{
        .name = "escape_trim_chars_argument_is_not_spliced",
        .template = "{{ (h|safe)|trim(evil) }}|{{ h|trim(evil) }}|{{ (h|safe).lstrip(evil) }}|{{ (h|safe).removeprefix('<') }}",
        .context = "{\"h\": \"<b>x</b>\", \"evil\": \"<script>&'\\\"\"}",
        .autoescape = true,
    },
    .{
        .name = "escape_join_markup_separator_and_items",
        .template = "{{ l|join(evil) }}|{{ [h|safe, t]|join('<->') }}",
        .context = "{\"l\": [\"a\", \"b\"], \"h\": \"<b>\", \"t\": \"<i>\", \"evil\": \"<i>&'\\\"</i>\"}",
        .autoescape = true,
    },
    // Argument-taking filters whose result is not markup: the argument still
    // has to survive the round trip byte-exactly through the escaper.
    .{
        .name = "escape_argument_bearing_filters_on_plain_input",
        .template = "{{ long|truncate(25, true, evil) }}|{{ missing|default(evil) }}|{{ l|batch(2, evil)|list }}|{{ l|slice(2, evil)|list }}",
        .context = "{\"long\": \"abcdefghijabcdefghijabcdefghijabcdefghij\", \"l\": [\"<a>\", \"b\", \"c\"], \"evil\": \"<i>&'\\\"</i>\"}",
        .autoescape = true,
    },

    // ── autoescape × case-changing / splitting filters (audit F6/F7/F8) ─────
    //
    // The hole the F1/F8 section above didn't close: it covers `replace`,
    // `indent`, `trim`, `join` and plain argument-bearing filters, but never
    // crosses `autoescape=true` markup input with `capitalize`/`title`/
    // `center`/`truncate`, and never exercises the two ways of breaking a
    // markup string into pieces (`chars()`-based iteration vs `split()`) —
    // which the reference treats *oppositely* (iteration loses the mark,
    // split keeps it). Every case here was diffed live against Jinja2 3.1.6 +
    // markupsafe 3.0.3 before being fixed.
    .{
        .name = "escape_capitalize_title_center_truncate_preserve_markup",
        .template = "{{ (s|safe)|capitalize }}|{{ (s|safe)|title }}|{{ (s|safe)|center(12) }}|{{ (s|safe)|truncate(4,true) }}",
        .context = "{\"s\": \"<b>x</b>\"}",
        .autoescape = true,
    },
    // Same four filters, unsafe input: the whole result is still escaped as
    // ordinary text, because nothing marked it markup.
    .{
        .name = "escape_capitalize_title_center_truncate_plain_input",
        .template = "{{ s|capitalize }}|{{ s|title }}|{{ s|center(12) }}|{{ s|truncate(4,true) }}",
        .context = "{\"s\": \"<b>x</b>\"}",
        .autoescape = true,
    },
    // `truncate`'s own splice: a custom `end` argument is escaped when the
    // receiver is markup (the same `fReplace`-style splice rule), and the
    // whole thing is escaped as one block when the receiver is not.
    .{
        .name = "escape_truncate_end_argument_matrix",
        .template = "{{ (s|safe)|truncate(4, true, evil) }}|{{ s|truncate(4, true, evil) }}|{{ (s|safe)|truncate(4, true, evil|safe) }}",
        .context = "{\"s\": \"<b>xxxxxxxx</b>\", \"evil\": \"<i>\"}",
        .autoescape = true,
    },
    // `chars()`-based iteration (`|first`, `|last`, `|list`, `|batch`,
    // `|reverse`) loses the markup bit per character even when the whole
    // string was marked safe — `Markup` does not override `__iter__`, so
    // CPython's `str` iteration yields plain `str` characters.
    .{
        .name = "escape_chars_iteration_loses_markup_per_character",
        .template = "{{ (s|safe)|first }}|{{ (s|safe)|last }}|{{ (s|safe)|batch(2)|first|join('') }}|{{ (s|safe)|list|join('') }}",
        .context = "{\"s\": \"<b>x</b>\"}",
        .autoescape = true,
    },
    // `split()`/`splitlines()` do the OPPOSITE: `Markup.split()` returns
    // `Markup` parts, so the mark survives being broken apart this way.
    .{
        .name = "escape_split_preserves_markup_per_part",
        .template = "{{ (s|safe).split('x')|first }}|{{ (s|safe).split('x')|join('|') }}|{{ (s|safe).splitlines()|join('|') }}",
        .context = "{\"s\": \"<a>x</a>\\n<b>\"}",
        .autoescape = true,
    },
    // `reverse` reassembles bytes through `chars()` but re-wraps the RESULT
    // from the original input's markup bit (not per character) — pinned so a
    // future change to either helper is caught by the corpus, not just by
    // the fix that made this true.
    .{
        .name = "escape_reverse_preserves_markup_of_whole_result",
        .template = "{{ (s|safe)|reverse }}",
        .context = "{\"s\": \"<ab>\"}",
        .autoescape = true,
    },

    // ── title's word-boundary set (audit F7) ─────────────────────────────────
    //
    // Jinja2's `do_title` splits on `[-\s({[<]+` (verified live against
    // `jinja2.filters._word_beginning_split_re.pattern`), not on "any
    // non-alphabetic byte" — so `/`, `.`, `:`, `>`, `)`, `}`, `]`, digits and
    // `'` are ordinary mid-word bytes, which matters for the configuration
    // data (paths, FQDNs, interface names) this module is meant to render.
    .{ .name = "filter_title_word_boundary_set", .template = "{{ 'a/b c-d(e'|title }}|{{ 'eth0.100:tag'|title }}|{{ \"it's ok\"|title }}" },

    // ── methods on values ───────────────────────────────────────────────────
    .{ .name = "string_methods", .template = "{{ s.upper() }}|{{ s.startswith('he') }}|{{ s.split('l')|list }}|{{ s.replace('l','L') }}|{{ s.find('ll') }}", .context = "{\"s\": \"hello\"}" },
    .{ .name = "dict_methods", .template = "{{ d.keys()|list }}|{{ d.values()|list }}|{{ d.get('a') }}|{{ d.get('z', 'dflt') }}", .context = "{\"d\": {\"a\": 1, \"b\": 2}}" },
    .{ .name = "list_methods", .template = "{{ l.count(1) }}|{{ l.index(2) }}", .context = "{\"l\": [1,1,2]}" },
    .{ .name = "string_join_method", .template = "{{ '-'.join(['a','b']) }}" },

    // ── globals ─────────────────────────────────────────────────────────────
    .{ .name = "global_range_repr", .template = "{{ range(3)|list }}" },
    .{ .name = "global_dict", .template = "{{ dict(a=1, b=2) }}" },

    // ── further corners found worth pinning while the live oracle was up ────
    .{ .name = "bool_arithmetic", .template = "{{ true + true }}|{{ true * 3 }}|{{ false + 1 }}" },
    .{ .name = "conditional_without_else", .template = "[{{ 'a' if false }}]|[{{ 'a' if true }}]" },
    .{ .name = "undefined_equality_lenient", .template = "{{ missing == missing }}|{{ missing == none }}|{{ missing == 1 }}" },
    .{ .name = "sum_with_start", .template = "{{ [1,2,3]|sum(start=10) }}" },
    .{ .name = "concat_with_none", .template = "[{{ none ~ 'x' }}]|[{{ 1 ~ 2 }}]" },
    .{ .name = "map_string_then_join", .template = "{{ [1,2]|map('string')|join('+') }}|{{ 'abc'|list|join('') }}" },
    .{ .name = "loop_index_inside_if", .template = "{% for x in l %}{% if x > 1 %}{{ loop.index }};{% endif %}{% endfor %}", .context = "{\"l\": [1,2,3]}" },
    .{ .name = "nested_loop_first_last", .template = "{% for a in [1,2] %}{% for b in [1,2] %}{{ loop.first }}{{ loop.last }} {% endfor %}{{ loop.first }}{{ loop.last }}|{% endfor %}" },
    .{ .name = "filter_default_then_arithmetic", .template = "{{ (missing|default(1)) + 1 }}" },
    .{ .name = "autoescape_filter_block", .template = "{% filter upper %}{{ s }}{% endfilter %}", .context = "{\"s\": \"<b>\"}", .autoescape = true },
    .{ .name = "dict_items_render_directly", .template = "{{ d.items()|list }}", .context = "{\"d\": {\"a\": 1}}" },
    .{ .name = "slice_step_zero_errors", .template = "{{ l[::0] }}", .context = "{\"l\": [1,2]}", .expect_error = true },
    .{ .name = "string_multiplied_by_zero", .template = "[{{ 'ab' * 0 }}]|[{{ 'ab' * -1 }}]" },
    .{ .name = "chained_filters_on_dict", .template = "{{ d|dictsort|first }}", .context = "{\"d\": {\"b\": 1, \"a\": 2}}" },
    .{ .name = "whitespace_only_template", .template = "   \n   " },
    .{ .name = "tag_at_very_start_and_end", .template = "{{ 1 }}mid{{ 2 }}" },

    // ── out-of-range numeric arguments to argument-taking filters ───────────
    //
    // The shape this corpus was missing (audit F8/F3): every filter case above
    // feeds an argument-taking filter a small in-range literal and plain
    // alphanumeric input, so the whole "what does the reference do with a
    // negative or out-of-range argument" question went unasked — and eleven
    // unchecked narrowing casts sat behind it, each an abort on a spelling the
    // reference renders. The inputs here deliberately carry `<`, `>` and `/`
    // as well, and one case takes its argument from the *context* rather than
    // from the template, which is the data path no fuzz harness reached.
    .{ .name = "filter_replace_negative_count", .template = "{{ s|replace('a','b',-1) }}|{{ s|replace('a','b',-5) }}|{{ s|replace('a','b',0) }}", .context = "{\"s\": \"a<a>a\"}" },
    .{ .name = "filter_replace_count_from_data", .template = "{{ s|replace('a','b',n) }}", .context = "{\"s\": \"a<a>a\", \"n\": -5}" },
    .{ .name = "filter_indent_negative_width", .template = "[{{ s|indent(-1, true) }}]", .context = "{\"s\": \"a\\n<b>\\nc\"}" },
    .{ .name = "filter_center_negative_width", .template = "[{{ s|center(-1) }}]|[{{ s|center(0) }}]", .context = "{\"s\": \"a/b\"}" },
    .{ .name = "filter_int_out_of_range_base", .template = "{{ s|int(0, -1) }}|{{ s|int(0, 99) }}", .context = "{\"s\": \"10\"}" },
    .{ .name = "filter_round_saturating_precision", .template = "{{ x|round(10000000000) }}|{{ x|round(-10000000000) }}|{{ n|round(-400) }}", .context = "{\"x\": 1.5, \"n\": 15}" },
    .{ .name = "filter_batch_negative_linecount", .template = "{{ l|batch(-1)|list }}|{{ l|batch(-1,'x')|list }}|{{ e|batch(-1)|list }}", .context = "{\"l\": [\"a/b\", \"c\", 3], \"e\": []}" },
    .{ .name = "filter_slice_negative_slices", .template = "{{ l|slice(-1)|list }}|{{ l|slice(-2,'x')|list }}", .context = "{\"l\": [1,2,3]}" },
    .{ .name = "filter_tojson_negative_indent", .template = "{{ d|tojson(-1) }}", .context = "{\"d\": {\"b\": 1, \"a\": \"<x>\"}}" },
    // The reference *refuses* these three, so all this pins is that we refuse
    // too — which is the point: before the fix they aborted the process.
    .{ .name = "filter_truncate_negative_length", .template = "{{ s|truncate(-1) }}", .context = "{\"s\": \"abcdefghijklmnop\"}", .expect_error = true },
    .{ .name = "filter_truncate_negative_leeway", .template = "{{ s|truncate(5, true, '...', -1) }}", .context = "{\"s\": \"abcdefghijklmnop\"}", .expect_error = true },
    .{ .name = "global_range_float_out_of_range", .template = "{{ range(1e300)|length }}", .expect_error = true },
    // W2-03: the repetition guard multiplied before it checked, and `4` times
    // `2^62` is exactly `0` once `usize` wraps — so in ReleaseFast the guard
    // passed and `@memcpy` wrote past a zero-length buffer.
    .{ .name = "repeat_str_product_overflows", .template = "{{ (s * 4611686018427387904)|length }}", .context = "{\"s\": \"abcd\"}", .expect_error = true },
    .{ .name = "repeat_list_product_overflows", .template = "{{ (l * 4611686018427387904)|length }}", .context = "{\"l\": [1,2,3,4]}", .expect_error = true },
    // Not in the audit's site list — found by building the numeric-argument
    // fuzz harness the audit said was missing. `i += step` in `pySlice` and
    // `stop - start` in `range()` are the same class: `i64` arithmetic on a
    // number that crossed the trust boundary, here through the *context*.
    .{ .name = "slice_step_saturates_at_i64_bounds", .template = "{{ l[::big] }}|{{ l[::small] }}|{{ l[1::big] }}", .context = "{\"l\": [1,2,3], \"big\": 9223372036854775807, \"small\": -9223372036854775808}" },
    .{ .name = "range_span_overflows_i64", .template = "{{ range(small, big)|length }}", .context = "{\"big\": 9223372036854775807, \"small\": -9223372036854775808}", .expect_error = true },
    .{ .name = "range_fill_steps_past_i64_end", .template = "{{ range(bigm1, big, big)|list }}|{{ range(smallp1, small, small)|list }}", .context = "{\"big\": 9223372036854775807, \"bigm1\": 9223372036854775806, \"small\": -9223372036854775808, \"smallp1\": -9223372036854775807}" },

    // ── inheritance ─────────────────────────────────────────────────────────
    .{
        .name = "extends_basic",
        .templates = &.{.{ .name = "base", .source = "[{% block body %}base{% endblock %}]" }},
        .template = "{% extends 'base' %}{% block body %}child{% endblock %}",
    },
    .{
        .name = "extends_block_not_overridden",
        .templates = &.{.{ .name = "base", .source = "[{% block a %}A{% endblock %}{% block b %}B{% endblock %}]" }},
        .template = "{% extends 'base' %}{% block a %}a!{% endblock %}",
    },
    .{
        .name = "extends_child_text_is_discarded",
        .templates = &.{.{ .name = "base", .source = "[{% block x %}base{% endblock %}]" }},
        .template = "{% extends 'base' %}THIS TEXT VANISHES{% block x %}c{% endblock %}",
    },
    .{
        .name = "extends_child_toplevel_set_is_visible_in_block",
        .templates = &.{.{ .name = "base", .source = "[{% block x %}base{% endblock %}]" }},
        .template = "{% extends 'base' %}{% set v = 42 %}{% block x %}{{ v }}{% endblock %}",
    },
    .{
        .name = "extends_computed_name",
        .templates = &.{.{ .name = "b1", .source = "ONE {% block x %}{% endblock %}" }},
        .template = "{% extends n %}{% block x %}!{% endblock %}",
        .context = "{\"n\": \"b1\"}",
    },
    .{
        .name = "extends_name_from_set_above_it",
        .templates = &.{.{ .name = "b2", .source = "TWO {% block x %}{% endblock %}" }},
        .template = "{% set which = 'b2' %}{% extends which %}{% block x %}!{% endblock %}",
    },
    .{
        .name = "super_three_levels",
        .templates = &.{
            .{ .name = "a", .source = "A[{% block x %}a{% endblock %}]" },
            .{ .name = "b", .source = "{% extends 'a' %}{% block x %}b({{ super() }}){% endblock %}" },
        },
        .template = "{% extends 'b' %}{% block x %}c({{ super() }}){% endblock %}",
    },
    .{
        .name = "super_twice_in_one_block",
        .templates = &.{.{ .name = "a", .source = "{% block x %}a{% endblock %}" }},
        .template = "{% extends 'a' %}{% block x %}{{ super() }}{{ super() }}{% endblock %}",
    },
    .{
        .name = "super_skips_a_level_that_does_not_define_it",
        .templates = &.{
            .{ .name = "a", .source = "{% block x %}a{% endblock %}" },
            .{ .name = "b", .source = "{% extends 'a' %}" },
        },
        .template = "{% extends 'b' %}{% block x %}[{{ super() }}]{% endblock %}",
    },
    .{
        .name = "nested_blocks",
        .templates = &.{.{ .name = "base", .source = "[{% block o %}o({% block i %}i{% endblock %}){% endblock %}]" }},
        .template = "{% extends 'base' %}{% block i %}I{% endblock %}",
    },
    .{
        .name = "nested_blocks_outer_overridden_drops_inner",
        .templates = &.{.{ .name = "base", .source = "[{% block o %}o({% block i %}i{% endblock %}){% endblock %}]" }},
        .template = "{% extends 'base' %}{% block o %}O{% endblock %}{% block i %}I{% endblock %}",
    },
    .{
        .name = "block_in_for_is_not_scoped_by_default",
        .templates = &.{.{ .name = "base", .source = "{% for i in [1,2] %}{% block x %}[{{ i }}]{% endblock %}{% endfor %}" }},
        .template = "{% extends 'base' %}{% block x %}<{{ i }}>{% endblock %}",
    },
    .{
        .name = "block_in_for_scoped_sees_the_loop_var",
        .templates = &.{.{ .name = "base", .source = "{% for i in [1,2] %}{% block x scoped %}[{{ i }}]{% endblock %}{% endfor %}" }},
        .template = "{% extends 'base' %}{% block x scoped %}<{{ i }}>{% endblock %}",
    },
    .{
        .name = "block_sees_template_level_set_of_the_root",
        .templates = &.{.{ .name = "base", .source = "{% set r = 'R' %}{% block x %}{{ r }}{% endblock %}" }},
        .template = "{% extends 'base' %}{% block x %}[{{ r }}]{% endblock %}",
    },
    .{
        .name = "block_body_may_contain_a_for",
        .templates = &.{.{ .name = "base", .source = "{% block x %}{% endblock %}" }},
        .template = "{% extends 'base' %}{% block x %}{% for i in [1,2] %}{{ i }}{% endfor %}{% endblock %}",
    },
    .{
        .name = "required_block_overridden",
        .templates = &.{.{ .name = "base", .source = "[{% block x required %}{% endblock %}]" }},
        .template = "{% extends 'base' %}{% block x %}ok{% endblock %}",
    },
    .{
        .name = "required_block_not_overridden_errors",
        .templates = &.{.{ .name = "base", .source = "[{% block x required %}{% endblock %}]" }},
        .template = "{% extends 'base' %}",
        .expect_error = true,
    },
    .{
        .name = "endblock_may_repeat_the_name",
        .templates = &.{.{ .name = "base", .source = "[{% block x %}b{% endblock x %}]" }},
        .template = "{% extends 'base' %}{% block x %}c{% endblock x %}",
    },
    .{
        .name = "self_block_reference",
        .templates = &.{.{ .name = "base", .source = "{% block x %}X{% endblock %}|{{ self.x() }}" }},
        .template = "{% extends 'base' %}{% block x %}Y{% endblock %}",
    },
    .{
        .name = "extends_missing_template_errors",
        .template = "{% extends 'nope' %}",
        .expect_error = true,
    },
    .{
        .name = "extends_cycle_errors",
        .templates = &.{.{ .name = "a", .source = "{% extends 'a' %}" }},
        .template = "{% extends 'a' %}",
        .expect_error = true,
    },

    // ── include ─────────────────────────────────────────────────────────────
    .{
        .name = "include_basic",
        .templates = &.{.{ .name = "inc", .source = "<included>" }},
        .template = "a{% include 'inc' %}b",
    },
    .{
        .name = "include_sees_context_by_default",
        .templates = &.{.{ .name = "inc", .source = "<{{ v }}>" }},
        .template = "{% set v = 1 %}{% include 'inc' %}",
    },
    .{
        .name = "include_without_context_sees_nothing",
        .templates = &.{.{ .name = "inc", .source = "<{{ v }}><{{ ctxvar }}>" }},
        .template = "{% set v = 1 %}{% include 'inc' without context %}",
        .context = "{\"ctxvar\": \"C\"}",
    },
    .{
        .name = "include_sees_the_loop_variable",
        .templates = &.{.{ .name = "inc", .source = "<{{ i }}>" }},
        .template = "{% for i in [1,2] %}{% include 'inc' %}{% endfor %}",
    },
    .{
        .name = "include_set_does_not_leak_back",
        .templates = &.{.{ .name = "inc", .source = "{% set w = 9 %}[{{ w }}]" }},
        .template = "{% include 'inc' %}[{{ w }}]",
    },
    .{
        .name = "include_ignore_missing",
        .template = "{% include 'nope' ignore missing %}[end]",
    },
    .{
        .name = "include_missing_without_ignore_errors",
        .template = "{% include 'nope' %}",
        .expect_error = true,
    },
    .{
        .name = "include_candidate_list_picks_the_first_that_exists",
        .templates = &.{.{ .name = "b", .source = "B" }},
        .template = "{% include ['nope', 'b'] %}",
    },
    .{
        .name = "include_candidate_list_all_missing_errors",
        .template = "{% include ['nope', 'alsonope'] %}",
        .expect_error = true,
    },
    .{
        .name = "include_candidate_list_all_missing_ignored",
        .template = "[{% include ['nope', 'alsonope'] ignore missing %}]",
    },
    .{
        .name = "include_of_a_template_that_extends",
        .templates = &.{
            .{ .name = "base", .source = "B[{% block x %}b{% endblock %}]" },
            .{ .name = "c", .source = "{% extends 'base' %}{% block x %}C{% endblock %}" },
        },
        .template = "{% include 'c' %}",
    },
    .{
        .name = "include_inside_a_macro_sees_the_parameter",
        .templates = &.{.{ .name = "inc", .source = "<{{ a }}>" }},
        .template = "{% macro m(a) %}{% include 'inc' %}{% endmacro %}{{ m(7) }}",
    },
    .{
        .name = "include_runs_in_order_with_surrounding_sets",
        .templates = &.{.{ .name = "inc", .source = "<{{ v }}>" }},
        .template = "{% include 'inc' %}{% set v = 1 %}{% include 'inc' %}",
    },
    .{
        .name = "include_self_errors",
        .templates = &.{.{ .name = "loop", .source = "x{% include 'loop' %}" }},
        .template = "{% include 'loop' %}",
        .expect_error = true,
    },

    // ── import ──────────────────────────────────────────────────────────────
    .{
        .name = "import_defaults_to_without_context",
        .templates = &.{.{ .name = "m", .source = "{% macro f() %}<{{ v }}>{% endmacro %}" }},
        .template = "{% set v = 1 %}{% import 'm' as m %}{{ m.f() }}",
    },
    .{
        .name = "import_with_context",
        .templates = &.{.{ .name = "m", .source = "{% macro f() %}<{{ v }}>{% endmacro %}" }},
        .template = "{% set v = 1 %}{% import 'm' as m with context %}{{ m.f() }}",
    },
    .{
        .name = "import_without_context_hides_the_render_context_too",
        .templates = &.{.{ .name = "m", .source = "{% macro f() %}<{{ ctxvar }}>{% endmacro %}" }},
        .template = "{% import 'm' as m %}{{ m.f() }}",
        .context = "{\"ctxvar\": \"C\"}",
    },
    .{
        .name = "import_with_context_is_a_snapshot_not_a_view",
        .templates = &.{.{ .name = "m", .source = "{% macro f() %}<{{ v }}>{% endmacro %}" }},
        .template = "{% import 'm' as m with context %}{% set v = 'later' %}{{ m.f() }}",
    },
    .{
        .name = "import_module_level_set_is_visible_to_its_macros",
        .templates = &.{.{ .name = "m", .source = "{% set mv = 'M' %}{% macro f() %}<{{ mv }}>{% endmacro %}" }},
        .template = "{% import 'm' as m %}{{ m.f() }}",
    },
    .{
        .name = "import_macro_sees_a_module_set_written_after_it",
        .templates = &.{.{ .name = "m", .source = "{% macro f() %}<{{ mv }}>{% endmacro %}{% set mv = 'LATE' %}" }},
        .template = "{% import 'm' as m %}{{ m.f() }}",
    },
    .{
        .name = "import_produces_no_output",
        .templates = &.{.{ .name = "m", .source = "LOOSE TEXT{% macro f() %}F{% endmacro %}" }},
        .template = "[{% import 'm' as m %}]{{ m.f() }}",
    },
    .{
        .name = "import_exposes_module_variables_not_just_macros",
        .templates = &.{.{ .name = "m", .source = "{% set answer = 42 %}" }},
        .template = "{% import 'm' as m %}{{ m.answer }}",
    },
    .{
        .name = "from_import_with_alias",
        .templates = &.{.{ .name = "m", .source = "{% macro f(a) %}f={{ a }}{% endmacro %}" }},
        .template = "{% from 'm' import f as g %}{{ g(3) }}",
    },
    .{
        .name = "from_import_several",
        .templates = &.{.{ .name = "m", .source = "{% macro a() %}A{% endmacro %}{% macro b() %}B{% endmacro %}" }},
        .template = "{% from 'm' import a, b %}{{ a() }}{{ b() }}",
    },
    .{
        .name = "from_import_missing_name_is_undefined_not_an_error",
        .templates = &.{.{ .name = "m", .source = "{% macro f() %}{% endmacro %}" }},
        .template = "[{% from 'm' import g %}{{ g }}]",
    },
    .{
        .name = "from_import_with_context",
        .templates = &.{.{ .name = "m", .source = "{% macro f() %}<{{ v }}>{% endmacro %}" }},
        .template = "{% set v = 'V' %}{% from 'm' import f with context %}{{ f() }}",
    },
    .{
        .name = "import_missing_template_errors",
        .template = "{% import 'nope' as m %}",
        .expect_error = true,
    },
    .{
        .name = "import_ignores_blocks_in_the_module",
        .templates = &.{.{ .name = "m", .source = "{% block b %}B{% endblock %}{% macro f() %}F{% endmacro %}" }},
        .template = "{% import 'm' as m %}{{ m.f() }}",
    },

    // ── macros ──────────────────────────────────────────────────────────────
    .{ .name = "macro_local_definition_and_call", .template = "{% macro m(a) %}[{{ a }}]{% endmacro %}{{ m(1) }}{{ m('x') }}" },
    .{ .name = "macro_defaults_and_keywords", .template = "{% macro f(a, b=2) %}{{ a }}{{ b }}{% endmacro %}{{ f(1) }}{{ f(1,9) }}{{ f(b=8,a=7) }}" },
    .{ .name = "macro_missing_argument_is_undefined", .template = "{% macro f(a) %}[{{ a }}]{% endmacro %}{{ f() }}" },
    .{ .name = "macro_sees_a_later_template_level_set", .template = "{% macro m(a) %}[{{ a }}{{ v }}]{% endmacro %}{% set v='V' %}{{ m(1) }}" },
    .{ .name = "macro_varargs_and_kwargs", .template = "{% macro f(a) %}{{ a }}|{{ varargs }}|{{ kwargs }}{% endmacro %}{{ f(1,2,3,k=4) }}" },
    .{ .name = "macro_varargs_empty", .template = "{% macro f(a) %}{{ varargs }}{% endmacro %}{{ f(1) }}" },
    .{ .name = "macro_extra_positional_without_varargs_errors", .template = "{% macro f(a) %}{{ a }}{% endmacro %}{{ f(1,2) }}", .expect_error = true },
    .{ .name = "macro_unexpected_keyword_errors", .template = "{% macro f(a) %}{{ a }}{% endmacro %}{{ f(1, zzz=2) }}", .expect_error = true },
    .{ .name = "macro_introspection_attributes", .template = "{% macro f(a, b=1) %}{% endmacro %}{{ f.name }}|{{ f.arguments }}|{{ f.catch_kwargs }}|{{ f.catch_varargs }}|{{ f.caller }}" },
    .{ .name = "macro_repr", .template = "{% macro f() %}x{% endmacro %}{{ f }}" },
    .{ .name = "macro_recursive_by_name", .template = "{% macro f(n) %}{{ n }}{% if n > 0 %}{{ f(n-1) }}{% endif %}{% endmacro %}{{ f(3) }}" },
    .{ .name = "macro_infinite_recursion_errors", .template = "{% macro f() %}{{ f() }}{% endmacro %}{{ f() }}", .expect_error = true },
    .{ .name = "macro_inside_a_for_body", .template = "{% for i in [1,2] %}{% macro m() %}[{{ i }}]{% endmacro %}{{ m() }}{% endfor %}" },
    .{ .name = "macro_output_is_a_value", .template = "{% macro m() %}  pad  {% endmacro %}[{{ m()|trim }}]" },
    .{
        .name = "imported_macro_uses_a_caller_registered_filter",
        .templates = &.{.{ .name = "m", .source = "{% macro f(x) %}{{ x|upper }}!{% endmacro %}" }},
        .template = "{% import 'm' as m %}{{ m.f('hi') }}",
    },
    .{
        .name = "imported_macro_calls_another_macro_in_its_module",
        .templates = &.{.{ .name = "m", .source = "{% macro a() %}A{% endmacro %}{% macro b() %}[{{ a() }}]{% endmacro %}" }},
        .template = "{% from 'm' import b %}{{ b() }}",
    },

    // ── call / caller ───────────────────────────────────────────────────────
    .{ .name = "call_block_basic", .template = "{% macro m() %}<{{ caller() }}>{% endmacro %}{% call m() %}BODY{% endcall %}" },
    .{ .name = "call_block_with_arguments", .template = "{% macro m() %}{{ caller('X', 2) }}{% endmacro %}{% call(a, b) m() %}<{{ a }}{{ b }}>{% endcall %}" },
    .{ .name = "call_block_with_keyword_argument", .template = "{% macro m() %}{{ caller(x=1) }}{% endmacro %}{% call(x) m() %}[{{ x }}]{% endcall %}" },
    .{ .name = "call_block_body_sees_the_enclosing_loop", .template = "{% macro m() %}({{ caller() }}){% endmacro %}{% for i in [1,2] %}{% call m() %}{{ i }}{% endcall %}{% endfor %}" },
    .{ .name = "call_block_caller_invoked_twice", .template = "{% macro m() %}{{ caller() }}{{ caller() }}{% endmacro %}{% call m() %}x{% endcall %}" },
    .{ .name = "call_block_on_a_macro_without_caller_errors", .template = "{% macro m() %}M{% endmacro %}{% call m() %}body{% endcall %}", .expect_error = true },
    .{
        .name = "call_block_on_an_imported_macro",
        .templates = &.{.{ .name = "m", .source = "{% macro wrap() %}[{{ caller() }}]{% endmacro %}" }},
        .template = "{% import 'm' as m %}{% call m.wrap() %}inner{% endcall %}",
    },

    // ── recursive loops ─────────────────────────────────────────────────────
    .{
        .name = "for_recursive_tree",
        .template = "{% for i in t recursive %}[{{ i.n }}{{ loop(i.c) if i.c }}]{% endfor %}",
        .context = "{\"t\": [{\"n\": 1, \"c\": [{\"n\": 2, \"c\": []}]}, {\"n\": 3, \"c\": []}]}",
    },
    .{
        .name = "for_recursive_depth_and_length",
        .template = "{% for i in t recursive %}{{ loop.depth }}/{{ loop.length }} {{ loop(i.c) }}{% endfor %}",
        .context = "{\"t\": [{\"c\": [{\"c\": []}, {\"c\": []}]}]}",
    },
    .{
        .name = "for_recursive_indent",
        .template = "{% for i in t recursive %}{{ '  ' * (loop.depth0) }}{{ i.n }}\n{{ loop(i.c) }}{% endfor %}",
        .context = "{\"t\": [{\"n\": \"a\", \"c\": [{\"n\": \"b\", \"c\": []}]}]}",
    },

    // ── composition + autoescape ────────────────────────────────────────────
    .{ .name = "autoescape_macro_output_is_markup", .template = "{% macro m() %}<b>{{ x }}</b>{% endmacro %}{{ m() }}", .context = "{\"x\": \"<i>\"}", .autoescape = true },
    .{
        .name = "autoescape_block_and_super",
        .templates = &.{.{ .name = "base", .source = "{% block x %}<b>{% endblock %}" }},
        .template = "{% extends 'base' %}{% block x %}{{ super() }}{{ v }}{% endblock %}",
        .context = "{\"v\": \"<i>\"}",
        .autoescape = true,
    },
    .{
        .name = "autoescape_included_output_is_not_double_escaped",
        .templates = &.{.{ .name = "inc", .source = "<b>{{ v }}</b>" }},
        .template = "{% include 'inc' %}",
        .context = "{\"v\": \"<i>\"}",
        .autoescape = true,
    },
    .{ .name = "autoescape_caller_output", .template = "{% macro m() %}[{{ caller() }}]{% endmacro %}{% call m() %}<i>{{ v }}{% endcall %}", .context = "{\"v\": \"<b>\"}", .autoescape = true },

    // ── composition + whitespace control ────────────────────────────────────
    .{
        .name = "extends_with_trim_and_lstrip",
        .templates = &.{.{ .name = "base", .source = "start\n    {% block x %}\n    body\n    {% endblock %}\nend\n" }},
        .template = "{% extends 'base' %}\n{% block x %}\n  child\n{% endblock %}\n",
        .trim_blocks = true,
        .lstrip_blocks = true,
    },
    .{
        .name = "include_with_trim_blocks",
        .templates = &.{.{ .name = "inc", .source = "{% for i in [1,2] %}\n{{ i }}\n{% endfor %}" }},
        .template = "A\n{% include 'inc' %}\nB",
        .trim_blocks = true,
        .lstrip_blocks = true,
    },
    .{
        .name = "macro_whitespace_control",
        .template = "{% macro m(x) -%}\n  {{ x }}\n{%- endmacro %}[{{ m(1) }}]",
    },

    // ── a realistic composed configuration ──────────────────────────────────
    .{
        .name = "config_composed_device",
        .templates = &.{
            .{
                .name = "device_base",
                .source =
                \\hostname {{ host }}
                \\!
                \\{% block interfaces %}{% endblock %}
                \\!
                \\{% block routing %}no ip routing{% endblock %}
                \\!
                ,
            },
            .{
                .name = "macros",
                .source =
                \\{% macro iface(name, addr, mask, desc=none) %}
                \\interface {{ name }}
                \\{% if desc %} description {{ desc }}
                \\{% endif %} ip address {{ addr }} {{ mask }}
                \\{% endmacro %}
                ,
            },
        },
        .template =
        \\{% extends 'device_base' %}
        \\{% import 'macros' as m %}
        \\{% block interfaces %}
        \\{% for i in interfaces %}{{ m.iface(i.name, i.addr, i.mask, i.desc) }}{% endfor %}
        \\{% endblock %}
        \\{% block routing %}{{ super() }}
        \\ip routing
        \\{% endblock %}
        ,
        .context =
        \\{"host": "sw1", "interfaces": [
        \\  {"name": "Gi0/1", "addr": "10.0.0.1", "mask": "255.255.255.0", "desc": "uplink"},
        \\  {"name": "Gi0/2", "addr": "10.0.1.1", "mask": "255.255.255.0", "desc": null}
        \\]}
        ,
        .trim_blocks = true,
        .lstrip_blocks = true,
    },

    // ── realistic device-configuration templates ────────────────────────────
    .{
        .name = "config_interfaces",
        .template =
        \\hostname {{ host }}
        \\!
        \\{% for i in interfaces %}
        \\interface {{ i.name }}
        \\{% if i.description is defined %}
        \\ description {{ i.description }}
        \\{% endif %}
        \\{% if i.address %}
        \\ ip address {{ i.address }} {{ i.mask }}
        \\{% else %}
        \\ no ip address
        \\{% endif %}
        \\ {{ 'shutdown' if i.shutdown else 'no shutdown' }}
        \\!
        \\{% endfor %}
        ,
        .context =
        \\{"host": "sw1", "interfaces": [
        \\  {"name": "Gi0/1", "description": "uplink", "address": "10.0.0.1", "mask": "255.255.255.0", "shutdown": false},
        \\  {"name": "Gi0/2", "address": null, "shutdown": true}
        \\]}
        ,
        .trim_blocks = true,
        .lstrip_blocks = true,
    },
    .{
        .name = "config_acl_with_namespace",
        .template =
        \\{% set ns = namespace(seq=10) %}
        \\{% for r in rules %}
        \\{{ ns.seq }} {{ r.action }} {{ r.proto|default('ip') }} {{ r.src }} {{ r.dst }}
        \\{% set ns.seq = ns.seq + 10 %}
        \\{% endfor %}
        ,
        .context =
        \\{"rules": [{"action": "permit", "src": "any", "dst": "any"},
        \\           {"action": "deny", "proto": "tcp", "src": "10.0.0.0/8", "dst": "any"}]}
        ,
        .trim_blocks = true,
        .lstrip_blocks = true,
    },
    .{
        .name = "config_json_payload",
        .template = "{\"name\": {{ name|tojson }}, \"tags\": {{ tags|tojson }}}",
        .context = "{\"name\": \"a\\\"b\", \"tags\": [\"x\", \"y\"]}",
    },
    // ── S3 built-ins (2026-11-13): format, wordwrap, filesizeformat, groupby, tests, Unicode case ──
    .{ .name = "s3_format_docs", .template = "{{ '%s - %s'|format('Hello?', 'Foo!') }}" },
    .{ .name = "s3_format_int_flags", .template = "{{ '%d|%5d|%-5d|%05d|%+d|% d|%.3d'|format(42, 42, 42, 42, 42, 42, 5) }}" },
    .{ .name = "s3_format_radix", .template = "{{ '%x %X %o %#x %#X %#o %x'|format(255, 255, 8, 255, 255, 8, -255) }}" },
    .{ .name = "s3_format_trunc_float_as_int", .template = "{{ '%d|%d|%i|%u'|format(3.9, -3.9, true, 7) }}" },
    .{ .name = "s3_format_float_rounding", .template = "{{ '%.2f|%8.3f|%.0f|%.0f|%.0f|%.1f|%.1f|%.2f'|format(2.675, 3.14159, 0.5, 1.5, 2.5, 0.05, 0.25, 1.005) }}" },
    .{ .name = "s3_format_float_exp", .template = "{{ '%e|%E|%.0e|%.3e|%e'|format(12345.678, 0.00012, 5.5, 0, 1e100) }}" },
    .{ .name = "s3_format_float_g", .template = "{{ '%g|%g|%g|%g|%g|%G|%#g|%.3g|%.10g'|format(0.0001, 1234567.0, 100000.0, 1e6, 0.00001234, 1e-10, 1.5, 3.14159, 0.1) }}" },
    .{ .name = "s3_format_float_misc", .template = "{{ '%f|%f|%g|%+.1f|%010.2f|%-8.1f|%f'|format(-0.0, 1e22, 0.0, 2.25, -3.14159, 2.5, 5e-324) }}" },
    .{ .name = "s3_format_special_floats", .template = "{{ '%f|%e|%g|%010f|%F'|format(1e999, -1e999, 1e999, 1e999, 1e999) }}" },
    .{ .name = "s3_format_str_repr_char", .template = "{{ '%s %r|%5.1s|%-4s|%c%c|100%%'|format('a', 'a', 'abc', 'z', 65, 'z') }}" },
    .{ .name = "s3_format_str_of_values", .template = "{{ '%s %s %s %s %s'|format(none, true, [1, 'x'], 1.5, {'a': 1}) }}" },
    .{ .name = "s3_format_star", .template = "{{ '%*d|%-*d|%.*f'|format(5, 42, 5, 42, 2, 3.14159) }}" },
    .{ .name = "s3_format_mapping", .template = "{{ '%(a)s-%(b)05.1f'|format(a=1, b=2.25) }}" },
    .{ .name = "s3_format_mapping_as_value", .template = "{{ '%s'|format(a=1) }}" },
    .{ .name = "s3_format_no_args", .template = "{{ '100%%'|format() }}|{{ 'plain'|format }}" },
    .{ .name = "s3_format_unicode_width", .template = "{{ '%5s|%-5s|%.2s'|format('éé', 'éé', 'éèà') }}" },
    .{ .name = "s3_format_too_few", .template = "{{ '%s %s'|format(1) }}", .expect_error = true },
    .{ .name = "s3_format_too_many", .template = "{{ '%s'|format(1, 2) }}", .expect_error = true },
    .{ .name = "s3_format_bad_type", .template = "{{ '%d'|format('x') }}", .expect_error = true },
    .{ .name = "s3_format_pos_and_kw", .template = "{{ '%s'|format(1, a=2) }}", .expect_error = true },
    .{ .name = "s3_format_key_with_pos", .template = "{{ '%(a)s'|format(1) }}", .expect_error = true },
    .{ .name = "s3_format_incomplete", .template = "{{ '%'|format() }}", .expect_error = true },
    .{ .name = "s3_format_bad_conv", .template = "{{ '%y'|format(1) }}", .expect_error = true },
    .{ .name = "s3_format_hex_of_float", .template = "{{ '%x'|format(1.5) }}", .expect_error = true },
    .{ .name = "s3_format_markup_escapes_args", .template = "{{ '<%s>'|safe|format('<b>') }}", .autoescape = true },
    .{ .name = "s3_format_plain_escaped_after", .template = "{{ '<%s>'|format('<b>') }}", .autoescape = true },
    .{ .name = "s3_format_markup_repr_arg", .template = "{{ '%r|%s'|safe|format('<a>', '<b>'|safe) }}", .autoescape = true },

    .{ .name = "s3_filesize_decimal", .template = "{{ [1, 100, 999, 1000, 1500, 1000000, 1000000000, 1000000000000]|map('filesizeformat')|join('|') }}" },
    .{ .name = "s3_filesize_binary", .template = "{{ [100, 1000, 1024, 1000000, 1048576, 1073741824]|map('filesizeformat', true)|join('|') }}" },
    .{ .name = "s3_filesize_negative_zero", .template = "{{ -5|filesizeformat }}|{{ 0|filesizeformat }}|{{ -1|filesizeformat }}|{{ -1500|filesizeformat }}|{{ 0.5|filesizeformat }}" },
    .{ .name = "s3_filesize_string_and_float", .template = "{{ '2048'|filesizeformat }}|{{ 1500.5|filesizeformat }}|{{ true|filesizeformat }}" },
    .{ .name = "s3_filesize_huge", .template = "{{ 5e27|filesizeformat }}|{{ 1e30|filesizeformat(true) }}|{{ 1e20|filesizeformat }}" },
    .{ .name = "s3_filesize_rounding", .template = "{{ 1050|filesizeformat }}|{{ 1250|filesizeformat }}|{{ 1350|filesizeformat }}|{{ 1049|filesizeformat(true) }}" },
    .{ .name = "s3_filesize_none", .template = "{{ none|filesizeformat }}", .expect_error = true },
    .{ .name = "s3_filesize_bad_string", .template = "{{ 'abc'|filesizeformat }}", .expect_error = true },

    .{ .name = "s3_wordwrap_docs", .template = "{{ s|wordwrap(20) }}", .context = "{\"s\": \"Hello!\\nThis is Jinja saying something.\"}" },
    .{ .name = "s3_wordwrap_basic", .template = "{{ 'Hello world'|wordwrap(5) }}|{{ 'short'|wordwrap }}|{{ ''|wordwrap(5) }}|{{ '   '|wordwrap(5) }}" },
    .{ .name = "s3_wordwrap_spaces_dropped", .template = "{{ 'a  b   c'|wordwrap(1, true, '<br>') }}|{{ '  lead  trail  '|wordwrap(6) }}" },
    .{ .name = "s3_wordwrap_blank_lines", .template = "{{ s|wordwrap(10) }}", .context = "{\"s\": \"a\\n\\nb\\r\\nc d e f g h i j k\\n\"}" },
    .{ .name = "s3_wordwrap_long_word", .template = "{{ 'abcdefghij'|wordwrap(4) }}|{{ 'abcdefghij kl'|wordwrap(4, false) }}|{{ 'x abcdefghij y'|wordwrap(4) }}" },
    .{ .name = "s3_wordwrap_hyphen", .template = "{{ 'well-known fact'|wordwrap(8) }}|{{ 'well-known fact'|wordwrap(8, true, none, false) }}" },
    .{ .name = "s3_wordwrap_hyphen_long", .template = "{{ 'this-is-a-useful-feature-for-reformatting-posts'|wordwrap(12) }}|{{ 'this-is-a-useful-feature'|wordwrap(12, false) }}" },
    .{ .name = "s3_wordwrap_hyphen_edges", .template = "{{ '-- a -b -- c-- d- --e well--known x-1-2 a-b-c-d'|wordwrap(5) }}" },
    .{ .name = "s3_wordwrap_emdash", .template = "{{ 'Look, goof-ball -- use the -b option!'|wordwrap(14) }}|{{ 'word--another--third'|wordwrap(8) }}|{{ 'foo--bar baz'|wordwrap(5) }}" },
    .{ .name = "s3_wordwrap_wrapstring", .template = "{{ 'one two three four'|wordwrap(8, true, '<br>\\n') }}|{{ 'one two three'|wordwrap(7, wrapstring='|') }}" },
    .{ .name = "s3_wordwrap_unicode", .template = "{{ 'ěščř ěščř ž'|wordwrap(4) }}|{{ 'ěščřžýáíé'|wordwrap(4) }}" },
    .{ .name = "s3_wordwrap_tabs", .template = "{{ 'a\\tb\\tc d'|wordwrap(3) }}" },
    .{ .name = "s3_wordwrap_markup_in", .template = "{{ s|safe|wordwrap(6) }}", .context = "{\"s\": \"<b>one</b> <i>two</i> three\"}", .autoescape = true },
    .{ .name = "s3_wordwrap_plain_escaped", .template = "{{ s|wordwrap(6) }}", .context = "{\"s\": \"<b>one</b> <i>two</i> three\"}", .autoescape = true },
    .{ .name = "s3_wordwrap_zero_width", .template = "{{ 'a b'|wordwrap(0) }}", .expect_error = true },
    .{ .name = "s3_wordwrap_negative_width", .template = "{{ 'a b'|wordwrap(-3) }}", .expect_error = true },
    .{ .name = "s3_wordwrap_huge_width", .template = "{{ 'a b'|wordwrap(9223372036854775807) }}" },

    .{ .name = "s3_groupby_docs", .template = "{% for city, items in users|groupby('city') %}{{ city }}: {% for u in items %}{{ u.name }}{% if not loop.last %}, {% endif %}{% endfor %};{% endfor %}", .context = "{\"users\": [{\"name\": \"emma\", \"city\": \"NYC\"}, {\"name\": \"smith\", \"city\": \"WA\"}, {\"name\": \"john\", \"city\": \"NYC\"}]}" },
    .{ .name = "s3_groupby_attrs", .template = "{% for g in users|groupby('city') %}{{ g.grouper }}={{ g.list|length }} {% endfor %}", .context = "{\"users\": [{\"name\": \"a\", \"city\": \"b\"}, {\"name\": \"c\", \"city\": \"a\"}, {\"name\": \"d\", \"city\": \"b\"}]}" },
    .{ .name = "s3_groupby_repr", .template = "{{ users|groupby('k') }}", .context = "{\"users\": [{\"k\": 2}, {\"k\": 1}, {\"k\": 2}]}" },
    .{ .name = "s3_groupby_case_insensitive", .template = "{% for g in xs|groupby('k') %}[{{ g.grouper }}:{{ g.list|map(attribute='k')|join(',') }}]{% endfor %}", .context = "{\"xs\": [{\"k\": \"B\"}, {\"k\": \"a\"}, {\"k\": \"A\"}, {\"k\": \"b\"}, {\"k\": \"Ä\"}]}" },
    .{ .name = "s3_groupby_case_sensitive", .template = "{% for g in xs|groupby('k', case_sensitive=true) %}[{{ g.grouper }}:{{ g.list|length }}]{% endfor %}", .context = "{\"xs\": [{\"k\": \"B\"}, {\"k\": \"a\"}, {\"k\": \"A\"}, {\"k\": \"b\"}]}" },
    .{ .name = "s3_groupby_default", .template = "{% for g in xs|groupby('k', default='z') %}{{ g.grouper }}:{{ g.list|length }} {% endfor %}", .context = "{\"xs\": [{\"k\": \"a\"}, {}, {\"j\": 1}]}" },
    .{ .name = "s3_groupby_dotted", .template = "{% for g in xs|groupby('a.b') %}{{ g.grouper }}:{{ g.list|length }} {% endfor %}", .context = "{\"xs\": [{\"a\": {\"b\": 2}}, {\"a\": {\"b\": 1}}, {\"a\": {\"b\": 2}}]}" },
    .{ .name = "s3_groupby_index", .template = "{% for g in xs|groupby(0) %}{{ g.grouper }}:{{ g.list|length }} {% endfor %}", .context = "{\"xs\": [[1, \"x\"], [0, \"y\"], [1, \"z\"]]}" },
    .{ .name = "s3_groupby_empty", .template = "{{ []|groupby('k')|length }}|{{ []|groupby('k') }}" },
    .{ .name = "s3_groupby_float_keys", .template = "{% for g in xs|groupby('k') %}{{ g.grouper }}:{{ g.list|length }} {% endfor %}", .context = "{\"xs\": [{\"k\": 1.5}, {\"k\": 1}, {\"k\": 1.0}, {\"k\": true}]}" },
    .{ .name = "s3_groupby_mixed_keys", .template = "{{ xs|groupby('k') }}", .context = "{\"xs\": [{\"k\": 1}, {\"k\": \"a\"}]}", .expect_error = true },
    .{ .name = "s3_groupby_all_none", .template = "{{ xs|groupby('k') }}", .context = "{\"xs\": [{\"k\": null}, {\"k\": null}]}", .expect_error = true },
    .{ .name = "s3_groupby_single_none", .template = "{{ xs|groupby('k') }}", .context = "{\"xs\": [{\"k\": null}]}" },

    .{ .name = "s3_test_sameas", .template = "{{ none is sameas none }}{{ true is sameas true }}{{ false is sameas none }}{{ false is sameas true }}{{ 1 is sameas 1 }}{{ 'a' is sameas 'a' }}" },
    .{ .name = "s3_test_sameas_containers", .template = "{% set l = [1] %}{{ l is sameas l }}{{ l is sameas [1] }}{{ {} is sameas {} }}" },
    .{ .name = "s3_test_callable", .template = "{% macro m() %}{% endmacro %}{{ m is callable }}{{ 1 is callable }}{{ 'x' is callable }}{{ none is callable }}{{ [] is callable }}" },
    .{ .name = "s3_test_callable_loop", .template = "{% for i in [1] %}{{ loop is callable }}{% endfor %}" },

    .{ .name = "s3_case_upper_lower", .template = "{{ 'ěščř'|upper }}|{{ 'ÉCOLE ŘEČ'|lower }}|{{ 'straße'|upper }}|{{ 'ΑΣ'|lower }}|{{ 'ΑΣ Σ ΑΣΑ'|lower }}" },
    .{ .name = "s3_case_special", .template = "{{ 'ß'|upper }}|{{ 'ǆ'|upper }}|{{ 'ǅ'|upper }}|{{ 'ǅ'|lower }}|{{ 'ŉ'|upper }}|{{ 'ﬁ'|upper }}|{{ 'ǰ'|upper }}" },
    .{ .name = "s3_case_turkish", .template = "{{ 'İ'|lower }}|{{ 'İstanbul'|lower }}|{{ 'ı'|upper }}|{{ 'I'|lower }}|{{ 'i'|upper }}|{{ 'İ'|lower|length }}" },
    .{ .name = "s3_case_capitalize", .template = "{{ 'ěščř ŘEČ'|capitalize }}|{{ 'ǆ'|capitalize }}|{{ 'ǅx'|capitalize }}|{{ 'ßa'|capitalize }}|{{ 'ﬁx'|capitalize }}|{{ ''|capitalize }}" },
    .{ .name = "s3_case_title_filter", .template = "{{ 'ěščř ŘEČ'|title }}|{{ 'hello-world (x) [y] {z} <w>'|title }}|{{ 'ǆ ǅ ß ﬁ'|title }}|{{ \"it's ok\"|title }}|{{ 'a/b.c:d'|title }}" },
    .{ .name = "s3_case_title_method", .template = "{{ 'hello wörld'.title() }}|{{ \"it's ok\".title() }}|{{ 'ǆx ß ﬁ'.title() }}|{{ 'ΑΣ'.title() }}|{{ 'a1b2 c-d'.title() }}" },
    .{ .name = "s3_case_methods", .template = "{{ 'straße'.upper() }}|{{ 'ΑΣ'.lower() }}|{{ 'ǅ'.capitalize() }}" },
    .{ .name = "s3_case_is_upper_lower", .template = "{{ 'ĚŠČŘ' is upper }}{{ 'ěščř' is lower }}{{ 'Ěščř' is upper }}{{ '123' is upper }}{{ 'ǅ' is upper }}{{ 'ǅ' is lower }}{{ 'ß' is lower }}{{ 'ẞ' is upper }}{{ 'A1' is upper }}{{ '' is lower }}" },
    .{ .name = "s3_case_unique_sort", .template = "{{ ['É', 'é', 'e']|unique|list }}|{{ ['é', 'E', 'ž', 'Ž']|sort|join(',') }}|{{ ['ß', 'SS', 'ss']|unique|list|length }}|{{ ['Ä', 'a', 'ä']|sort|join(',') }}" },
    .{ .name = "s3_case_markup", .template = "{{ '<b>é</b>'|safe|upper }}|{{ '<b>É</b>'|safe|lower }}|{{ '<b>é</b>'|safe|capitalize }}|{{ '<b>é</b>'|safe|title }}|{{ ('<b>é</b>'|safe).title() }}", .autoescape = true },
    .{ .name = "s3_case_replace_after", .template = "{{ 'ÄÖ'|lower|replace('ä', 'x') }}" },

    // ── D9 part 1 (2026-11-17): call-site *args / **kwargs ──────────────────
    .{ .name = "d9_splat_positional", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(*xs) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_kwargs_only", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(**d) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_kwargs_override_default", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(1, 2, **dd) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_mixed", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(1, *ys, c=2) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_mixed_both", .template = "{% macro f(a) %}{{a}}|{{varargs}}|{{kwargs}}{% endmacro %}{{ f(1, *xs, k=2, **d) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_into_varargs_kwargs", .template = "{% macro f(a) %}{{a}}|{{varargs}}|{{kwargs}}{% endmacro %}{{ f(*xs, **e) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_trailing_comma", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(*xs, ) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_keyword_after_star", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(*ys, b=3) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_string", .template = "{% macro f(a,b) %}{{a}}{{b}}{% endmacro %}{{ f(*s) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_dict_keys", .template = "{% macro f(a,b) %}{{a}}{{b}}{% endmacro %}{{ f(*d) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_empty", .template = "{% macro f(a) %}{{a}}{% endmacro %}{{ f(*[], a=4) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_expression", .template = "{% macro f(a,b) %}{{a}}{{b}}{% endmacro %}{{ f(*xs[:2]) }}|{{ f(**{'a': 8, 'b': 9}) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_filter_args", .template = "{{ s|join(*sep) }}|{{ xs|join(**{'d': '-'}) }}|{{ xs|join(*[ '+' ]) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_test_args", .template = "{{ 6 is divisibleby(*[3]) }}|{{ 7 is divisibleby(*[3]) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_globals", .template = "{{ range(*xs)|list }}|{{ range(*[2, 5])|list }}|{{ dict(**d) }}|{{ dict(a=0, **e) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_namespace", .template = "{% set ns = namespace(**d) %}{{ ns.a }}{{ ns.b }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_call_block", .template = "{% macro f(x, y) %}[{{ x }}{{ y }}{{ caller() }}]{% endmacro %}{% call f(*ys, **{'y': 2}) %}c{% endcall %}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_call_block_caller_args", .template = "{% macro f() %}[{{ caller(*xs) }}]{% endmacro %}{% call(a, b, c) f() %}{{ a }}{{ b }}{{ c }}{% endcall %}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_nested", .template = "{% macro f(a,b) %}{{a}}{{b}}{% endmacro %}{{ f(*xs[1:]|reverse) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_in_loop", .template = "{% for k in xs %}{{ range(*[k])|list }}{% endfor %}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_splat_string_not_expanded_kw", .template = "{% macro f(a) %}{{a}}{% endmacro %}{{ f(*'x') }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}" },
    .{ .name = "d9_err_splat_int_positional", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(*n) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_splat_none_positional", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(*none) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_splat_list_as_mapping", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(**xs) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_splat_int_as_mapping", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(**n) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_splat_string_as_mapping", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(**s) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_duplicate_keyword_literal", .template = "{% macro f(a) %}{{a}}{% endmacro %}{{ f(a=1, a=2) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_duplicate_keyword_splat", .template = "{% macro f(a) %}{{a}}{% endmacro %}{{ f(a=1, **d1) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_duplicate_keyword_global", .template = "{{ dict(a=1, **d1) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_two_stars", .template = "{% macro f(a,b) %}{{a}}{{b}}{% endmacro %}{{ f(*xs, *xs) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_two_double_stars", .template = "{% macro f(a) %}{{a}}{% endmacro %}{{ f(**d1, **d1) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_positional_after_star", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(*xs, 1) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_positional_after_double_star", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(**d, 1) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_star_after_double_star", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(**d, *xs) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_keyword_after_double_star", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(**d, c=1) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_splat_unknown_keyword", .template = "{% macro f(a,b,c=9) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(1, 2, **e) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_splat_too_many_positional", .template = "{% macro f(a) %}{{a}}{% endmacro %}{{ f(*xs) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_splat_positional_and_keyword_clash", .template = "{% macro f(a) %}{{a}}{% endmacro %}{{ f(1, **d1) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },
    .{ .name = "d9_err_splat_unterminated", .template = "{{ f(*) }}", .context = "{\"xs\": [1, 2, 3], \"ys\": [4], \"d\": {\"a\": 1, \"b\": 2}, \"e\": {\"x\": 5}, \"d1\": {\"a\": 7}, \"sep\": [\"-\"], \"s\": \"ab\", \"n\": 5, \"dd\": {\"c\": 3}}", .expect_error = true },

    // ── a name the template or the context binds shadows the built-in global of that name ──
    .{ .name = "shadow_set_range", .template = "{% set range = 3 %}{{ range(2) }}", .expect_error = true },
    .{ .name = "shadow_ctx_int_range", .template = "{{ range(2) }}", .context = "{\"range\": 5}", .expect_error = true },
    .{ .name = "shadow_ctx_str_range", .template = "{{ range() }}", .context = "{\"range\": \"x\"}", .expect_error = true },
    .{ .name = "shadow_ctx_map_range", .template = "{{ range() }}", .context = "{\"range\": {\"a\": 1}}", .expect_error = true },
    .{ .name = "shadow_macro_range", .template = "{% macro range(a=1) %}M{{ a }}{% endmacro %}{{ range() }}{{ range(7) }}" },
    .{ .name = "shadow_for_range", .template = "{% for range in [1] %}{{ range(1) }}{% endfor %}", .expect_error = true },
    .{ .name = "shadow_value_range", .template = "{{ range }}|{{ range is defined }}|{{ range is callable }}", .context = "{\"range\": 5}" },
    .{ .name = "shadow_set_dict", .template = "{% set dict = 3 %}{{ dict(2) }}", .expect_error = true },
    .{ .name = "shadow_ctx_int_dict", .template = "{{ dict(2) }}", .context = "{\"dict\": 5}", .expect_error = true },
    .{ .name = "shadow_ctx_str_dict", .template = "{{ dict() }}", .context = "{\"dict\": \"x\"}", .expect_error = true },
    .{ .name = "shadow_ctx_map_dict", .template = "{{ dict() }}", .context = "{\"dict\": {\"a\": 1}}", .expect_error = true },
    .{ .name = "shadow_macro_dict", .template = "{% macro dict(a=1) %}M{{ a }}{% endmacro %}{{ dict() }}{{ dict(7) }}" },
    .{ .name = "shadow_for_dict", .template = "{% for dict in [1] %}{{ dict(1) }}{% endfor %}", .expect_error = true },
    .{ .name = "shadow_value_dict", .template = "{{ dict }}|{{ dict is defined }}|{{ dict is callable }}", .context = "{\"dict\": 5}" },
    .{ .name = "shadow_set_namespace", .template = "{% set namespace = 3 %}{{ namespace(2) }}", .expect_error = true },
    .{ .name = "shadow_ctx_int_namespace", .template = "{{ namespace(2) }}", .context = "{\"namespace\": 5}", .expect_error = true },
    .{ .name = "shadow_ctx_str_namespace", .template = "{{ namespace() }}", .context = "{\"namespace\": \"x\"}", .expect_error = true },
    .{ .name = "shadow_ctx_map_namespace", .template = "{{ namespace() }}", .context = "{\"namespace\": {\"a\": 1}}", .expect_error = true },
    .{ .name = "shadow_macro_namespace", .template = "{% macro namespace(a=1) %}M{{ a }}{% endmacro %}{{ namespace() }}{{ namespace(7) }}" },
    .{ .name = "shadow_for_namespace", .template = "{% for namespace in [1] %}{{ namespace(1) }}{% endfor %}", .expect_error = true },
    .{ .name = "shadow_value_namespace", .template = "{{ namespace }}|{{ namespace is defined }}|{{ namespace is callable }}", .context = "{\"namespace\": 5}" },
    .{ .name = "shadow_set_cycler", .template = "{% set cycler = 3 %}{{ cycler(2) }}", .expect_error = true },
    .{ .name = "shadow_ctx_int_cycler", .template = "{{ cycler(2) }}", .context = "{\"cycler\": 5}", .expect_error = true },
    .{ .name = "shadow_ctx_str_cycler", .template = "{{ cycler() }}", .context = "{\"cycler\": \"x\"}", .expect_error = true },
    .{ .name = "shadow_ctx_map_cycler", .template = "{{ cycler() }}", .context = "{\"cycler\": {\"a\": 1}}", .expect_error = true },
    .{ .name = "shadow_macro_cycler", .template = "{% macro cycler(a=1) %}M{{ a }}{% endmacro %}{{ cycler() }}{{ cycler(7) }}" },
    .{ .name = "shadow_for_cycler", .template = "{% for cycler in [1] %}{{ cycler(1) }}{% endfor %}", .expect_error = true },
    .{ .name = "shadow_value_cycler", .template = "{{ cycler }}|{{ cycler is defined }}|{{ cycler is callable }}", .context = "{\"cycler\": 5}" },
    .{ .name = "shadow_set_joiner", .template = "{% set joiner = 3 %}{{ joiner(2) }}", .expect_error = true },
    .{ .name = "shadow_ctx_int_joiner", .template = "{{ joiner(2) }}", .context = "{\"joiner\": 5}", .expect_error = true },
    .{ .name = "shadow_ctx_str_joiner", .template = "{{ joiner() }}", .context = "{\"joiner\": \"x\"}", .expect_error = true },
    .{ .name = "shadow_ctx_map_joiner", .template = "{{ joiner() }}", .context = "{\"joiner\": {\"a\": 1}}", .expect_error = true },
    .{ .name = "shadow_macro_joiner", .template = "{% macro joiner(a=1) %}M{{ a }}{% endmacro %}{{ joiner() }}{{ joiner(7) }}" },
    .{ .name = "shadow_for_joiner", .template = "{% for joiner in [1] %}{{ joiner(1) }}{% endfor %}", .expect_error = true },
    .{ .name = "shadow_value_joiner", .template = "{{ joiner }}|{{ joiner is defined }}|{{ joiner is callable }}", .context = "{\"joiner\": 5}" },
    .{ .name = "shadow_set_lipsum", .template = "{% set lipsum = 3 %}{{ lipsum(2) }}", .expect_error = true },
    .{ .name = "shadow_ctx_int_lipsum", .template = "{{ lipsum(2) }}", .context = "{\"lipsum\": 5}", .expect_error = true },
    .{ .name = "shadow_ctx_str_lipsum", .template = "{{ lipsum() }}", .context = "{\"lipsum\": \"x\"}", .expect_error = true },
    .{ .name = "shadow_ctx_map_lipsum", .template = "{{ lipsum() }}", .context = "{\"lipsum\": {\"a\": 1}}", .expect_error = true },
    .{ .name = "shadow_macro_lipsum", .template = "{% macro lipsum(a=1) %}M{{ a }}{% endmacro %}{{ lipsum() }}{{ lipsum(7) }}" },
    .{ .name = "shadow_for_lipsum", .template = "{% for lipsum in [1] %}{{ lipsum(1) }}{% endfor %}", .expect_error = true },
    .{ .name = "shadow_value_lipsum", .template = "{{ lipsum }}|{{ lipsum is defined }}|{{ lipsum is callable }}", .context = "{\"lipsum\": 5}" },
    .{ .name = "shadow_loop_not_recursive", .template = "{% for i in [1] %}{{ loop(1) }}{% endfor %}", .expect_error = true },
    .{ .name = "shadow_loop_set", .template = "{% for i in [1] %}{% set loop = 3 %}{{ loop(1) }}{% endfor %}", .expect_error = true },

    // ── host functions (Environment.addFunction); the set is reference.py host_functions() ──
    .{ .name = "host_pos_kw", .template = "{{ h_echo(1, 'a', k=2, z='q') }}", .host = true },
    .{ .name = "host_no_args", .template = "{{ h_echo() }}", .host = true },
    .{ .name = "host_unsafe_result_escaped", .template = "{{ h_echo('<x>', k='&') }}", .autoescape = true, .host = true },
    .{ .name = "host_unsafe_result_plain", .template = "{{ h_echo('<x>', k='&') }}", .host = true },
    .{ .name = "host_markup_result_kept", .template = "{{ h_safe('<x>') }}", .autoescape = true, .host = true },
    .{ .name = "host_markup_result_plain", .template = "{{ h_safe('<x>') }}", .host = true },
    .{ .name = "host_result_filtered_unsafe", .template = "{{ h_echo(1)|upper }}", .autoescape = true, .host = true },
    .{ .name = "host_result_filtered_markup", .template = "{{ h_safe('a')|upper }}|{{ h_safe('a')|e }}", .autoescape = true, .host = true },
    .{ .name = "host_result_safe_filter", .template = "{{ h_echo('<')|safe }}", .autoescape = true, .host = true },
    .{ .name = "host_arg_markup_stays_markup", .template = "{{ h_ident(h_safe('<b>')) }}", .autoescape = true, .host = true },
    .{ .name = "host_arg_unsafe", .template = "{{ h_ident('<b>') }}", .autoescape = true, .host = true },
    .{ .name = "host_set_shadows", .template = "{% set h_echo = 3 %}{{ h_echo(1) }}", .expect_error = true, .host = true },
    .{ .name = "host_ctx_int_shadows", .template = "{{ h_echo(1) }}", .context = "{\"h_echo\": 5}", .expect_error = true, .host = true },
    .{ .name = "host_ctx_str_shadows_value", .template = "{{ h_echo }}|{{ h_echo is callable }}", .context = "{\"h_echo\": \"x\"}", .host = true },
    .{ .name = "host_macro_shadows", .template = "{% macro h_echo(a) %}M{{ a }}{% endmacro %}{{ h_echo(1) }}", .host = true },
    .{ .name = "host_for_target_shadows", .template = "{% for h_echo in [1] %}{{ h_echo(1) }}{% endfor %}", .expect_error = true, .host = true },
    .{ .name = "host_replaces_builtin_lipsum", .template = "{{ lipsum() }}|{{ lipsum(3, html=false) }}", .host = true },
    .{ .name = "host_builtin_shadowed_by_ctx", .template = "{{ lipsum() }}", .context = "{\"lipsum\": 5}", .expect_error = true, .host = true },
    .{ .name = "host_builtin_shadowed_by_set", .template = "{% set lipsum = 5 %}{{ lipsum() }}", .expect_error = true, .host = true },
    .{ .name = "host_value_is_callable", .template = "{{ h_echo is callable }}|{{ h_echo is defined }}|{{ h_echo is undefined }}|{{ h_echo is mapping }}|{{ h_echo is iterable }}|{{ h_echo is string }}|{{ h_echo is number }}|{{ h_echo is sequence }}|{{ h_echo is none }}", .host = true },
    .{ .name = "host_truthy", .template = "{% if h_echo %}T{% else %}F{% endif %}|{{ h_echo|default(1) is callable }}", .host = true },
    .{ .name = "host_in_list_call", .template = "{% for f in [h_echo, h_ident] %}{{ f(1) }}{% endfor %}", .host = true },
    .{ .name = "host_subscript_call", .template = "{% set fs = [h_ident] %}{{ fs[0](2) }}|{{ fs.0(3) }}", .host = true },
    .{ .name = "host_paren_call", .template = "{{ (h_ident)(3) }}|{{ (h_ident if true else h_echo)(4) }}", .host = true },
    .{ .name = "host_map_attr_call", .template = "{% set d = {'f': h_ident} %}{{ d.f(4) }}|{{ d['f'](5) }}", .host = true },
    .{ .name = "host_namespace_attr_call", .template = "{% set ns = namespace(f=h_ident) %}{{ ns.f(6) }}", .host = true },
    .{ .name = "host_call_block", .template = "{% call h_twice() %}x{% endcall %}", .host = true },
    .{ .name = "host_call_block_autoescape", .template = "{% call h_twice() %}<{{ '&' }}>{% endcall %}", .autoescape = true, .host = true },
    .{ .name = "host_call_block_two_caller", .template = "{% call h_echo(1, caller=2) %}x{% endcall %}", .expect_error = true, .host = true },
    .{ .name = "host_ctx_call_macro", .template = "{% macro m(x) %}[{{ x }}]{% endmacro %}{{ h_call(m, 7) }}", .host = true },
    .{ .name = "host_ctx_call_function", .template = "{{ h_call(h_ident, 8) }}|{{ h_call(h_sum, 1, 2) }}", .host = true },
    .{ .name = "host_ctx_call_not_callable", .template = "{{ h_call(3) }}", .expect_error = true, .host = true },
    .{ .name = "host_recursion_through_macro", .template = "{% macro m(n) %}{{ h_call(m, n + 1) }}{% endmacro %}{{ m(0) }}", .expect_error = true, .host = true },
    .{ .name = "host_include_sees_function", .template = "{% include 'inc' %}", .templates = &.{.{ .name = "inc", .source = "i={{ h_ident(1) }}" }}, .host = true },
    .{ .name = "host_import_macro_sees_function", .template = "{% import 'm' as m %}{{ m.x() }}", .templates = &.{.{ .name = "m", .source = "{% macro x() %}{{ h_ident(2) }}{% endmacro %}" }}, .host = true },
    .{ .name = "host_import_without_context", .template = "{% import 'm' as m without context %}{{ m.x() }}", .templates = &.{.{ .name = "m", .source = "{% macro x() %}{{ h_ident(2) }}{% endmacro %}" }}, .host = true },
    .{ .name = "host_import_not_reexported", .template = "{% import 'm' as m %}{{ m.h_ident(1) }}", .templates = &.{.{ .name = "m", .source = "{{ 1 }}" }}, .expect_error = true, .host = true },
    .{ .name = "host_fail_raises", .template = "{{ h_fail(1) }}", .expect_error = true, .host = true },
    .{ .name = "host_fail_in_include", .template = "{% include 'inc' %}", .templates = &.{.{ .name = "inc", .source = "x\n{{ h_fail() }}" }}, .expect_error = true, .host = true },
    .{ .name = "host_arity_missing", .template = "{{ h_ident() }}", .expect_error = true, .host = true },
    .{ .name = "host_arity_extra", .template = "{{ h_ident(1, 2) }}", .expect_error = true, .host = true },
    .{ .name = "host_arity_keyword", .template = "{{ h_ident(x=1) }}", .host = true },
    .{ .name = "host_sum", .template = "{{ h_sum(1, 2, 3) }}|{{ h_sum(*[4, 5]) }}|{{ h_sum() }}|{{ h_sum(*range(5)) }}", .host = true },
    .{ .name = "host_sum_wrong_kind", .template = "{{ h_sum(1, 'a') }}", .expect_error = true, .host = true },
    .{ .name = "host_undefined_arg_lenient", .template = "{{ h_echo(nothere) }}", .host = true },
    .{ .name = "host_undefined_arg_strict", .template = "{{ h_echo(nothere) }}", .strict = true, .expect_error = true, .host = true },
    .{ .name = "host_undefined_callee", .template = "{{ nothere() }}", .expect_error = true, .host = true },
    .{ .name = "host_in_filter_block", .template = "{% filter upper %}{{ h_echo(1) }}{% endfilter %}", .host = true },
    .{ .name = "host_in_set_block", .template = "{% set x %}{{ h_echo(1) }}{% endset %}{{ x }}", .host = true },
    .{ .name = "host_in_loop", .template = "{% for i in range(3) %}{{ h_echo(i) }}{% endfor %}", .host = true },
    .{ .name = "host_nested_calls", .template = "{{ h_ident(h_ident(h_sum(1, h_sum(2, 3)))) }}", .host = true },
    .{ .name = "host_result_arithmetic", .template = "{{ h_sum(1, 2) + 1 }}|{{ h_sum(1, 2) * 2 }}", .host = true },
    .{ .name = "host_result_attr", .template = "{{ h_ident({'a': [1, 2]}).a[1] }}", .host = true },
    .{ .name = "host_identity_eq", .template = "{{ h_echo == h_echo }}|{{ h_echo == h_ident }}|{{ h_echo != h_ident }}|{{ h_echo in [h_echo] }}|{{ h_echo in [h_ident] }}", .host = true },
    .{ .name = "host_identity_dict_key", .template = "{{ {h_echo: 1}[h_echo] }}", .host = true },
    .{ .name = "host_identity_unique", .template = "{{ [h_echo, h_ident, h_echo]|unique|list|length }}", .host = true },
    .{ .name = "host_identity_first", .template = "{{ [h_echo, h_ident]|first == h_echo }}", .host = true },
    .{ .name = "host_sameas", .template = "{{ h_echo is sameas(h_ident) }}|{{ h_echo is sameas(h_echo) }}", .host = true },
    .{ .name = "expr_callee_joiner", .template = "{% set a = [joiner('-')] %}[{{ a[0]() }}][{{ a[0]() }}][{{ a[0]() }}]" },
    .{ .name = "expr_callee_cycler_not_callable", .template = "{% set a = [cycler(1, 2)] %}{{ a[0]() }}", .expect_error = true },
    .{ .name = "expr_callee_int_not_callable", .template = "{% set a = [1] %}{{ a[0]() }}", .expect_error = true },
    .{ .name = "call_block_nested_call_in_args", .template = "{% macro i(x) %}{{ x }}{% endmacro %}{% macro m(a) %}{{ caller() }}{{ a }}{% endmacro %}{% call m(i(1)) %}body{% endcall %}" },
    .{ .name = "call_block_method_call", .template = "{% macro m(a) %}{{ caller() }}{{ a }}{% endmacro %}{% set d = {'k': m} %}{% call d.k(2) %}body{% endcall %}" },
    .{ .name = "call_block_subscript_callee", .template = "{% macro m(a) %}{{ caller() }}{{ a }}{% endmacro %}{% set d = {'k': m} %}{% call d['k'](3) %}body{% endcall %}" },
    .{ .name = "host_try_nested_everything", .template = "{% extends 'base' %}{% block a %}{{ super() }}[{{ h_try(bad) }}]{% endblock %}", .templates = &.{ .{ .name = "base", .source = "{% macro bad() %}{{ 1 // 0 }}{% endmacro %}<{% block a %}A{{ h_try(bad) }}{% endblock %}|{% for i in [1, 2] %}{% call h_twice() %}({{ h_try(bad) }}{% include 'inc' %}{{ i }}&){% endcall %};{% endfor %}after {{ '<b>' }}>" }, .{ .name = "inc", .source = "{% for j in [7, 8] %}{% macro m() %}{{ 1 // 0 }}{% endmacro %}({{ h_try(m) }}{{ j }}){% endfor %}" } }, .autoescape = true, .host = true },
    .{ .name = "host_try_too_deep_then_normal", .template = "{% macro r(n) %}{{ r(n + 1) }}{% endmacro %}{% macro ok() %}OK{% endmacro %}{{ h_try(r, 0) }}{{ h_try(r, 0) }}|{{ ok() }}|{{ h_ident(5) }}", .host = true },
    .{ .name = "host_try_then_later_failure", .template = "{% macro bad() %}{{ 1 // 0 }}{% endmacro %}{{ h_try(bad) }}\n\n{{ h_fail(1) }}", .expect_error = true, .host = true },
    .{ .name = "host_try_loop_call", .template = "{% for x in [1, 2] recursive %}<{{ x }}{% if x < 2 %}{{ h_try(loop, [3, 4]) }}{% endif %}>{% endfor %}after|{% for x in [1] recursive %}{{ h_try(loop, 5) }}{% endfor %}", .host = true },
    .{ .name = "host_loop_is_callable_value", .template = "{% for x in [1] recursive %}{{ loop is callable }}{{ h_call(loop, [2]) if x == 1 else x }}{% endfor %}", .host = true },
    .{ .name = "recursive_loop_restores_parent_scope", .template = "{% for x in [1, 2] recursive %}[{{ loop.index }}{{ x }}{% set seen = x %}{% if x == 1 %}{{ loop([3]) }}{% endif %}{{ seen }}{{ loop.index }}{{ x }}{{ loop.depth }}]{% endfor %}" },
    .{ .name = "loop_value_reenters_its_own_loop", .template = "{% for a in [1] recursive %}{% set outer = loop %}{% for b in [7] recursive %}<{{ a }}{{ b }}{% if a == 1 %}{{ outer([2]) }}{% endif %}>{% endfor %}{% endfor %}" },
    .{ .name = "host_loop_value_reenters_its_own_loop", .template = "{% for a in [1] recursive %}{% set outer = loop %}{% for b in [7] recursive %}<{{ a }}{{ b }}{% if a == 1 %}{{ h_call(outer, [2]) }}{% endif %}>{% endfor %}{% endfor %}", .host = true },
    .{ .name = "loop_value_of_plain_loop_not_callable", .template = "{% for a in [1] recursive %}{% for b in [2] %}{{ loop(1) }}{% endfor %}{% endfor %}", .expect_error = true },
    .{ .name = "loop_value_through_macro", .template = "{% macro m(l) %}{{ l([2]) }}{% endmacro %}{% for b in [9] %}{% for a in [1] recursive %}<{{ b }}{{ a }}{% if a == 1 %}{{ m(loop) }}{% endif %}>{% endfor %}{% endfor %}" },
    .{ .name = "loop_value_inner_name_not_visible", .template = "{% for a in [1] recursive %}{% set outer = loop %}<{{ a }}{{ b }}{% for b in [7] %}{% if a == 1 %}{{ outer([2]) }}{% endif %}{% endfor %}>{% endfor %}" },
    .{ .name = "loop_value_through_imported_macro", .template = "{% from 'mac' import m %}{% for b in [9] %}{% for a in [1] recursive %}<{{ b }}{{ a }}{% if a == 1 %}{{ m(loop) }}{% endif %}>{% endfor %}{% endfor %}", .templates = &.{.{ .name = "mac", .source = "{% macro m(l) %}{{ l([2]) }}{% endmacro %}" }} },
    .{ .name = "loop_value_after_its_loop_ended", .template = "{% set ns = namespace(l=none) %}{% for a in [1] recursive %}{% set ns.l = loop %}<{{ a }}>{% endfor %}|{{ ns.l([5]) }}" },
    .{ .name = "loop_value_keeps_its_caller", .template = "{% macro m(l) %}{{ l([2]) }}{% endmacro %}{% macro o() %}{% for a in [1] recursive %}<{{ a }}{{ caller() }}{% if a == 1 %}{{ m(loop) }}{% endif %}>{% endfor %}{% endmacro %}{% call o() %}C{% endcall %}" },
    .{ .name = "loop_value_of_plain_loop_not_callable_seq", .template = "{% for b in [2] %}{% if b == 2 %}{{ loop([1]) }}{% endif %}{% endfor %}", .expect_error = true },
    .{ .name = "loop_value_sees_context_variable", .template = "{% for a in [1] recursive %}<{{ a }}{{ v }}{% if a == 1 %}{{ loop([2]) }}{% endif %}>{% endfor %}", .context = "{\"v\": \"V\"}" },
    .{ .name = "loop_value_of_imported_module_sees_no_context", .template = "{% import 'mod' as mo %}{{ mo.ns.l([2]) }}|{{ v }}", .templates = &.{.{ .name = "mod", .source = "{% set ns = namespace(l=none) %}{% for a in [1] recursive %}{% set ns.l = loop %}<{{ a }}{{ v }}>{% endfor %}" }}, .context = "{\"v\": \"V\"}" },
    .{ .name = "loop_value_keeps_the_autoescape_of_its_place", .template = "{% set ns = namespace(l=none) %}{% autoescape false %}{% for a in ['<'] recursive %}{% set ns.l = loop %}{{ a }}{% endfor %}{% endautoescape %}|{{ ns.l(['&']) }}|{{ '<' }}", .autoescape = true },
    .{ .name = "loop_value_keeps_self_through_a_macro", .template = "{% block b %}x{% endblock %}{% macro m(l) %}{{ l([2]) }}{% endmacro %}{% for a in [1] recursive %}<{{ a }}{{ self.b() }}{% if a == 1 %}{{ m(loop) }}{% endif %}>{% endfor %}" },
    .{ .name = "loop_value_leaves_self_of_its_caller", .template = "{% set ns = namespace(l=none) %}{% block b %}x{% endblock %}{% macro m(l) %}{{ l([2]) }}[{{ self.b() }}]{% endmacro %}{% for a in [1] recursive %}{% set ns.l = loop %}<{{ a }}{{ self.b() }}>{% endfor %}{{ m(ns.l) }}" },
    .{ .name = "loop_value_in_a_dict_reenters", .template = "{% for a in [1] recursive %}{% set d = {'l': loop} %}<{{ a }}{% if a == 1 %}{{ d.l([2]) }}{% endif %}>{% endfor %}" },
    .{ .name = "loop_value_ae_of_its_place_inner_escapes", .template = "{% set ns = namespace(l=none) %}{% for a in ['<'] recursive %}{% set ns.l = loop %}{{ a }}{% endfor %}{% autoescape false %}|{{ ns.l(['<']) }}{% endautoescape %}", .autoescape = true },
    .{ .name = "loop_value_of_imported_module_keeps_its_self", .template = "{% block b %}X{% endblock %}{% import 'mod' as mo %}{{ mo.ns.l([2]) }}|{{ self.b() }}", .templates = &.{.{ .name = "mod", .source = "{% block b %}M{% endblock %}{% set ns = namespace(l=none) %}[{{ self.b() }}]{% for a in [1] recursive %}{% set ns.l = loop %}<{{ a }}{{ self.b() }}>{% endfor %}" }} },
    // `self` belongs to the template the macro, loop or block was written in, wherever it is called from
    .{ .name = "self_chain_loop_first_use", .template = "{% block b %}X{% endblock %}{% import 'mod' as mo %}{{ mo.ns.l([2]) }}|{{ self.b() }}", .templates = &.{.{ .name = "mod", .source = "{% block b %}M{% endblock %}{% set ns = namespace(l=none) %}{% for a in [1] recursive %}{% set ns.l = loop %}<{{ a }}{{ self.b() }}>{% endfor %}" }} },
    .{ .name = "self_chain_macro_mod", .template = "{% block b %}X{% endblock %}{% import 'mod' as mo %}{{ mo.m() }}|{{ self.b() }}", .templates = &.{.{ .name = "mod", .source = "{% block b %}M{% endblock %}{% macro m() %}<{{ self.b() }}>{% endmacro %}" }} },
    .{ .name = "self_chain_macro_mod_from", .template = "{% block b %}X{% endblock %}{% from 'mod' import m %}{{ m() }}|{{ self.b() }}", .templates = &.{.{ .name = "mod", .source = "{% block b %}M{% endblock %}{% macro m() %}<{{ self.b() }}>{% endmacro %}" }} },
    .{ .name = "self_chain_nested_self", .template = "{% block b %}X{% endblock %}{% block c %}[{{ self.b() }}]{% endblock %}{% import 'mod' as mo %}{{ mo.m() }}", .templates = &.{.{ .name = "mod", .source = "{% block b %}M{% endblock %}{% block c %}({{ self.b() }}){% endblock %}{% macro m() %}<{{ self.c() }}>{% endmacro %}" }} },
    .{ .name = "self_chain_child_macro", .template = "{% extends 'p' %}{% macro m() %}<{{ self.b() }}>{% endmacro %}{% block c %}{{ m() }}{% endblock %}{% block b %}B{% endblock %}", .templates = &.{.{ .name = "p", .source = "{% block b %}P{% endblock %}|{% block c %}{% endblock %}" }} },
    .{ .name = "self_chain_child_macro_parent_block", .template = "{% extends 'p' %}{% macro m() %}<{{ self.b() }}>{% endmacro %}{% block c %}{{ m() }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "{% block b %}P{% endblock %}|{% block c %}{% endblock %}" }} },
    .{ .name = "self_chain_child_set_self", .template = "{% extends 'p' %}{% set x = self.b() %}{% block c %}{{ x }}{% endblock %}{% block b %}B{% endblock %}", .templates = &.{.{ .name = "p", .source = "{% block b %}P{% endblock %}|{% block c %}{% endblock %}" }} },
    .{ .name = "self_chain_mod_extends_macro", .template = "{% block b %}X{% endblock %}{% import 'mod' as mo %}{{ mo.m() }}", .templates = &.{ .{ .name = "mod", .source = "{% extends 'p' %}{% macro m() %}<{{ self.b() }}>{% endmacro %}{% block b %}B{{ super() }}{% endblock %}" }, .{ .name = "p", .source = "{% block b %}P{% endblock %}" } } },
    .{ .name = "self_chain_mod_extends_macro_pb", .template = "{% block b %}X{% endblock %}{% import 'mod' as mo %}{{ mo.m() }}", .templates = &.{ .{ .name = "mod", .source = "{% extends 'p' %}{% macro m() %}<{{ self.b() }}>{% endmacro %}" }, .{ .name = "p", .source = "{% block b %}P{% endblock %}" } } },
    .{ .name = "self_chain_caller_self", .template = "{% block b %}X{% endblock %}{% import 'mod' as mo %}{% call mo.m() %}{{ self.b() }}{% endcall %}", .templates = &.{.{ .name = "mod", .source = "{% block b %}M{% endblock %}{% macro m() %}<{{ self.b() }}{{ caller() }}>{% endmacro %}" }} },
    .{ .name = "self_chain_self_obj_passed", .template = "{% block b %}X{% endblock %}{% block c %}[{{ self.b() }}]{% endblock %}{% import 'mod' as mo %}{{ mo.m(self) }}", .templates = &.{.{ .name = "mod", .source = "{% block b %}M{% endblock %}{% macro m(s) %}<{{ s.c() }}>{% endmacro %}" }} },
    .{ .name = "self_chain_super_via_self_passed", .template = "{% extends 'p' %}{% block c %}{% import 'mod' as mo %}{{ mo.m(self) }}{% endblock %}{% block b %}B{{ super() }}{% endblock %}", .templates = &.{ .{ .name = "p", .source = "{% block b %}P{% endblock %}|{% block c %}{% endblock %}" }, .{ .name = "mod", .source = "{% block b %}M{% endblock %}{% macro m(s) %}<{{ s.b() }}>{% endmacro %}" } } },
    .{ .name = "self_chain_include_macro", .template = "{% block b %}X{% endblock %}{% macro m() %}<{{ self.b() }}>{% endmacro %}{% include 'i' %}", .templates = &.{.{ .name = "i", .source = "{% block b %}I{% endblock %}{{ m() }}{{ self.b() }}" }} },
    .{ .name = "self_chain_child_loop", .template = "{% extends 'p' %}{% set ns = namespace(l=none) %}{% for a in [1] recursive %}{% set ns.l = loop %}{{ a }}<{{ self.b() }}>{% endfor %}{% block c %}{{ ns.l([2]) }}{% endblock %}{% block b %}B{% endblock %}", .templates = &.{.{ .name = "p", .source = "{% block b %}P{% endblock %}|{% block c %}{% endblock %}" }} },
    .{ .name = "self_chain_mod_ctx", .template = "{% set v='V' %}{% import 'mod' as mo %}{{ mo.m() }}", .templates = &.{.{ .name = "mod", .source = "{% set w='W' %}{% block b %}M{{ v }}{{ w }}{% endblock %}{% macro m() %}<{{ self.b() }}>{% endmacro %}" }} },
    // what a template prints before and after its `extends`, outside its blocks
    .{ .name = "child_top_set_macro_result", .template = "{% extends 'p' %}{% macro m() %}M{% endmacro %}{% set x = m() %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_set_block", .template = "{% extends 'p' %}{% set x %}a{{ 1 }}{% endset %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_set_block_filter", .template = "{% extends 'p' %}{% set x | upper %}a{{ 1 }}{% endset %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_set_block_call", .template = "{% extends 'p' %}{% macro m() %}M{{ caller() }}{% endmacro %}{% set x %}{% call m() %}q{% endcall %}{% endset %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_imported_macro", .template = "{% extends 'p' %}{% import 'i' as i %}{% block c %}{{ i.m() }}{{ i.x }}{% endblock %}", .templates = &.{ .{ .name = "p", .source = "|{% block c %}{% endblock %}" }, .{ .name = "i", .source = "{% macro m() %}M{% endmacro %}{% set x = m() %}I" } } },
    .{ .name = "child_top_loop_in_macro", .template = "{% extends 'p' %}{% set ns = namespace(l=none) %}{% macro m() %}{% for a in [1] recursive %}{% set ns.l = loop %}{{ a }}{% endfor %}{% endmacro %}{% set x = m() %}{% block c %}{{ x }}{{ ns.l([2]) }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_set_block_include", .template = "{% extends 'p' %}{% set x %}{% include 'i' %}{% endset %}{% block c %}{{ x }}{% endblock %}", .templates = &.{ .{ .name = "p", .source = "|{% block c %}{% endblock %}" }, .{ .name = "i", .source = "{% macro m() %}M{% endmacro %}{% set x = m() %}I" } } },
    .{ .name = "child_top_set_block_block", .template = "{% extends 'p' %}{% set x %}{% block d %}D{% endblock %}{% endset %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_top_include", .template = "{% extends 'p' %}{% include 'i' %}{% block c %}{{ x }}{% endblock %}", .templates = &.{ .{ .name = "p", .source = "|{% block c %}{% endblock %}" }, .{ .name = "i", .source = "{% macro m() %}M{% endmacro %}{% set x = m() %}I" } } },
    .{ .name = "child_top_top_include_child", .template = "{% extends 'p' %}{% include 'k' %}{% block c %}{{ x }}{% endblock %}", .templates = &.{ .{ .name = "p", .source = "|{% block c %}{% endblock %}" }, .{ .name = "k", .source = "{% extends 'q' %}{% block e %}K{% endblock %}" }, .{ .name = "q", .source = "q{% block e %}{% endblock %}" } } },
    .{ .name = "child_top_top_filter_block", .template = "{% extends 'p' %}a{% filter upper %}b{{ 1 }}{% endfilter %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_top_call", .template = "{% extends 'p' %}{% macro m() %}M{{ caller() }}{% endmacro %}{% call m() %}q{% endcall %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_top_for", .template = "{% extends 'p' %}{% for a in [1] %}t{{ a }}{% endfor %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_top_if_set", .template = "{% extends 'p' %}{% if true %}t{% set x %}Q{% endset %}{% endif %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_set_block_for", .template = "{% extends 'p' %}{% set x %}{% for a in [1,2] %}t{{ a }}{% endfor %}{% endset %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_top_with_include", .template = "{% extends 'p' %}{% with %}{% include 'i' %}{% endwith %}{% block c %}{{ x }}{% endblock %}", .templates = &.{ .{ .name = "p", .source = "|{% block c %}{% endblock %}" }, .{ .name = "i", .source = "{% macro m() %}M{% endmacro %}{% set x = m() %}I" } } },
    .{ .name = "child_top_before_extends_text", .template = "T{% set x %}Q{% endset %}{% extends 'p' %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_macro_called_in_for", .template = "{% extends 'p' %}{% macro m() %}M{% endmacro %}{% set ns = namespace(v='') %}{% for a in [1,2] %}{% set ns.v = ns.v ~ m() %}{% endfor %}{% block c %}{{ ns.v }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_top_autoescape_set", .template = "{% extends 'p' %}{% autoescape true %}{% set x %}<{{ '<' }}{% endset %}{% endautoescape %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_set_block_self", .template = "{% extends 'p' %}{% set x %}{{ self.d() }}{% endset %}{% block d %}D{% endblock %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_call_in_set_macro_include", .template = "{% extends 'p' %}{% macro m() %}{% include 'i' %}{% endmacro %}{% set x = m() %}{% block c %}{{ x }}{% endblock %}", .templates = &.{ .{ .name = "p", .source = "|{% block c %}{% endblock %}" }, .{ .name = "i", .source = "{% macro m() %}M{% endmacro %}{% set x = m() %}I" } } },
    .{ .name = "child_top_top_filter_with_set", .template = "{% extends 'p' %}{% filter upper %}{% set y = 1 %}b{% endfilter %}{% block c %}{{ x }}{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}{% endblock %}" }} },
    .{ .name = "child_top_text_and_block_before", .template = "T{{ 1 }}{% block c %}C{% endblock %}{% extends 'p' %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}P{% endblock %}" }} },
    .{ .name = "child_top_conditional_not_taken", .template = "{% if v %}{% extends 'p' %}{% endif %}Z{% block c %}C{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}P{% endblock %}" }} },
    .{ .name = "child_top_loop_before", .template = "{% for a in [1,2] %}t{{ a }}{% endfor %}{% extends 'p' %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}P{% endblock %}" }} },
    .{ .name = "child_top_inside_if", .template = "{% if true %}a{% extends 'p' %}b{% endif %}c{% block c %}C{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}P{% endblock %}" }} },
    .{ .name = "child_top_conditional_taken", .template = "{% if v %}{% extends 'p' %}{% endif %}Z{% block c %}C{% endblock %}", .templates = &.{.{ .name = "p", .source = "|{% block c %}P{% endblock %}" }}, .context = "{\"v\": 1}" },
    // which blocks keep a `set` to themselves
    .{ .name = "set_scope_autoescape", .template = "{% autoescape true %}{% set x=1 %}{% endautoescape %}[{{ x }}]" },
    .{ .name = "set_scope_autoescape_shadow", .template = "{% set x=0 %}{% autoescape true %}{% set x=1 %}{{ x }}{% endautoescape %}[{{ x }}]" },
    .{ .name = "set_scope_autoescape_macro", .template = "{% autoescape true %}{% macro m() %}M{% endmacro %}{% endautoescape %}[{{ m is defined }}]" },
    .{ .name = "set_scope_filter_block", .template = "{% filter upper %}{% set x='a' %}{{ x }}{% endfilter %}[{{ x }}]" },
    .{ .name = "set_scope_set_block", .template = "{% set y %}{% set x='a' %}{{ x }}{% endset %}[{{ x }}]" },
    .{ .name = "set_scope_set_block_filter_sees_the_body", .template = "{% set y | replace('a', x) %}{% set x='b' %}a{% endset %}[{{ y }}{{ x }}]" },
    .{ .name = "set_scope_filter_block_filter_sees_the_body", .template = "{% filter replace('a', x) %}{% set x='b' %}a{% endfilter %}[{{ x }}]" },
    .{ .name = "host_sort_error", .template = "{{ [h_ident, h_echo]|sort }}", .expect_error = true, .host = true },
    .{ .name = "host_groupby_error", .template = "{{ [h_ident, h_echo]|groupby('x') }}", .expect_error = true, .host = true },
    .{ .name = "host_length_error", .template = "{{ h_echo|length }}", .expect_error = true, .host = true },
    .{ .name = "host_list_error", .template = "{{ h_echo|list }}", .expect_error = true, .host = true },
    .{ .name = "host_tojson_error", .template = "{{ h_echo|tojson }}", .expect_error = true, .host = true },
    .{ .name = "host_add_error", .template = "{{ h_echo + 1 }}", .expect_error = true, .host = true },
    .{ .name = "host_first_error", .template = "{{ h_echo|first }}", .expect_error = true, .host = true },
    .{ .name = "host_join_error", .template = "{{ h_echo|join }}", .expect_error = true, .host = true },
    .{ .name = "host_map_name_error", .template = "{{ [1]|map(h_echo)|list }}", .expect_error = true, .host = true },
};

// Case names must be unique — they are the key the transcript is read back
// by. Asserted at comptime here (this file is never a test target) and again,
// over the captured artifact, in `src/reference_replay_test.zig`.
comptime {
    @setEvalBranchQuota(1_000_000);
    for (cases, 0..) |a, i| {
        for (cases[i + 1 ..]) |b| {
            if (std.mem.eql(u8, a.name, b.name)) @compileError("duplicate corpus case name: " ++ a.name);
        }
    }
}

/// Serialize the corpus the way `reference.py` expects to read it.
pub fn toJson(gpa: std.mem.Allocator) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    const w = &aw.writer;
    try w.writeAll("[");
    for (cases, 0..) |c, i| {
        if (i != 0) try w.writeAll(",\n");
        try w.writeAll("{\"name\":");
        try std.json.Stringify.value(c.name, .{}, w);
        try w.writeAll(",\"template\":");
        try std.json.Stringify.value(c.template, .{}, w);
        try w.writeAll(",\"context\":");
        try std.json.Stringify.value(c.context, .{}, w);
        try w.writeAll(",\"templates\":{");
        for (c.templates, 0..) |t, ti| {
            if (ti != 0) try w.writeAll(",");
            try std.json.Stringify.value(t.name, .{}, w);
            try w.writeAll(":");
            try std.json.Stringify.value(t.source, .{}, w);
        }
        try w.writeAll("}");
        try w.print(
            ",\"autoescape\":{},\"strict\":{},\"trim_blocks\":{},\"lstrip_blocks\":{},\"keep_trailing_newline\":{},\"expect_error\":{},\"host\":{}}}",
            .{ c.autoescape, c.strict, c.trim_blocks, c.lstrip_blocks, c.keep_trailing_newline, c.expect_error, c.host },
        );
    }
    try w.writeAll("]\n");
    return aw.toOwnedSlice();
}
