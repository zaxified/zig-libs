#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Differential oracle for validate's rule semantics and its JSON Schema export.

A rule set means two things: what `validateJson` answers, and the JSON Schema
2020-12 document `writeJsonSchema` exports for it. This script generates rule
sets and documents from a fixed seed, writes the schema each set must export
(the mapping documented above `writeJsonSchema` in src/root.zig), and asks two
independent 2020-12 validators -- python-jsonschema and ajv 8 under bun, both
black boxes -- for their verdict on every document. Writes
`src/schema_oracle_vectors.zig`, replayed by `src/schema_oracle_test.zig` with
no Python and no bun at test time:

    python3 modules/validate/tools/schema_oracle.py > modules/validate/src/schema_oracle_vectors.zig
    python3 modules/validate/tools/schema_oracle.py --check   # re-take, compare with the committed file

Needs `bun` on PATH with ajv@8.20.0 in its cache (see tools/ajv_verdicts.js)
and the `jsonschema` package. No network.

`format` is left out: its vocabulary is anchored on the official
JSON-Schema-Test-Suite (src/json_schema_format_test.zig), and validators
differ there by profile, not by the semantics tested here. `custom` and
`Pattern.matcher` are code and have no schema form.

Where the two validators disagree, or where the module departs from the
schema by design, `want` is decided here and the case carries the class
that decided it (see CLASSES); every other case must get both validators'
common answer.
"""
import json
import math
import os
import platform
import random
import subprocess
import sys

import jsonschema
from importlib.metadata import version as pkg_version

SEED = 202012
N_SETS = 300
# The second batch (2026-11-05) draws the keys added then, from its own seed: the
# first batch's rule sets and documents stay byte-identical.
SEED2 = 202111
N_SETS2 = 150
DOCS_PER_SET = 7
HERE = os.path.dirname(os.path.abspath(__file__))

KINDS = ['string', 'int', 'float', 'bool', 'array', 'object', 'any']
NAMES = ['a', 'b', 'c', 'id', 'x.y', 'é']
STRINGS = ['', 'a', 'ab', 'abc', 'abcd', 'abcde', 'é', 'éé', 'ééé', '😀', 'a😀', '😀😀😀', 'x\n', 'ab\n',
           'red', 'green', 'Red', 'a-b', 'a]b', '^a', 'a$', 'a.b', '(a)', 'a/b', 'a\\b', 'â', '¢ü', 'ü¢']
PAT_TEXTS = ['a', 'ab', 'a-b', ']', '^', 'a.b', '(a)', 'a/b', '\\', 'é', '¢ü', 'abc', '[x]', '$', '*']
ENUMS = [['red', 'green'], ['a'], ['', 'a'], ['é', 'e'], ['1', 'true']]
NUMS = [-5, -1, 0, 1, 2, 3, 5, 10, 2.5, -0.5, 9007199254740992, 1e20]
NUM_TOKENS = ['0', '-0', '1', '2', '3', '5', '-1', '-5', '10', '11', '1.0', '2.5', '-0.5', '1e2', '1E1',
              '0.1', '3.0000000000000001', '9007199254740993', '9007199254740992',
              '100000000000000000000000', '-100000000000000000000000', '1e400', '1.5e300']

# Classes: why a case's `want` is not simply the two validators' common answer.
# The first two decide a case the validators split on; the last two are the
# module's documented departures from its own exported schema, applied on top.
# (PY_DOLLAR -- python's `re` letting `$` match before a final newline -- went
# away 2026-10-24: the export ends a pattern with `(?![\s\S])`, which every
# engine reads as the end of the text.)
CLASSES = {
    'F64_PRECISION': 'an integer beyond 2^53 against a bound or an enum entry: python compares exactly, ajv in '
                     'doubles; the module holds an integer to its bound and its entries exactly (since 2026-10-24) '
                     '-- python decides',
    'F64_OVERFLOW': 'a number beyond f64 (`1e400`) as an integer: ajv calls Infinity an integer '
                    '(`Infinity % 1` is NaN, which its check reads as no fraction); python and the module '
                    'refuse a non-finite value as an integer -- python decides',
    'BYTES': '`min_bytes`/`max_bytes` export only as annotations plus the code-point bounds they imply, '
             'so the schema is looser there (documented above `writeJsonSchema`) -- refused by the module',
    'IGNORE_CASE': '`one_of`/`none_of` under `ignore_case` export only as annotations, so the schema is looser '
                   'there (documented above `writeJsonSchema`) -- refused by the module',
    'LONE_SURROGATE': 'a string escape with an unpaired surrogate (`\\ud800`): std.json refuses the document '
                      '(RFC 8259 8.2 leaves it unpredictable) -- refused by the module',
}


# Crafted rule sets and documents, ahead of the generated ones: each class above
# and each departure the oracle has found gets a case whatever the seed draws.
CRAFTED = [
    ([{'field': 'a', 'kind': 'string', 'pattern': ('suffix', 'a')}], ['{"a":"a\\n"}', '{"a":"a"}']),
    ([{'field': 'a', 'kind': 'string', 'pattern': ('charset', 'ab')}], ['{"a":"ab\\n"}']),
    ([{'field': 'n', 'kind': 'int', 'max': 9007199254740992}], ['{"n":9007199254740993}', '{"n":9007199254740992}']),
    ([{'field': 'n', 'kind': 'int'}], ['{"n":1e400}', '{"n":100000000000000000000000}', '{"n":1e23}',
                                       '{"n":-100000000000000000000000}', '{"n":18446744073709551615}']),
    ([{'field': 'n', 'kind': 'float', 'max': 1e20}], ['{"n":1e400}', '{"n":100000000000000000000}']),
    ([{'field': 'c', 'kind': 'any', 'one_of': ['red', 'green']}],
     ['{"c":"red"}', '{"c":5}', '{"c":true}', '{"c":null}', '{"c":[]}', '{"c":{}}', '{"c":["red"]}']),
    ([{'field': 'c', 'kind': 'any', 'pattern': ('literal', 'x')}], ['{"c":"x"}', '{"c":0}', '{"c":null}', '{"c":{"x":1}}']),
    ([{'field': 'c', 'kind': 'string', 'allow_null': True, 'one_of': ['red', 'green']}], ['{"c":null}', '{"c":"blue"}']),
    ([{'field': 'c', 'kind': 'any', 'allow_null': True, 'one_of': ['a', 'b'], 'pattern': ('literal', 'a')}],
     ['{"c":null}', '{"c":"a"}', '{"c":"b"}', '{"c":1}']),
    ([{'field': 'c', 'kind': 'string', 'allow_null': True, 'pattern': ('literal', 'x')}], ['{"c":null}', '{"c":"y"}']),
    ([{'field': 's', 'kind': 'string', 'max_bytes': 3}], ['{"s":"éé"}', '{"s":"abc"}']),
    ([{'field': 's', 'kind': 'string', 'pattern': ('charset', '¢ü')}], ['{"s":"â"}', '{"s":"ü¢ü"}', '{"s":"ü¼"}']),
    ([{'field': 's', 'kind': 'string'}], ['{"s":"\\ud800"}', '{"s":"\\uD83D\\uDE00"}']),
    # 2026-10-24: `unique` (uniqueItems) and `one_of` on a number.
    ([{'field': 'a', 'kind': 'array', 'unique': True}],
     ['{"a":[]}', '{"a":[1,1.0]}', '{"a":[1,"1",true,null,0,false]}', '{"a":[{"x":1,"y":2},{"y":2,"x":1}]}',
      '{"a":[[1],[1.0]]}', '{"a":[[1,2],[2,1]]}', '{"a":[{"x":[1,{"y":null}]},{"x":[1,{"y":0}]}]}',
      '{"a":["a","b","a"]}', '{"a":[1e2,100]}', '{"a":[-0,0]}']),
    ([{'field': 'a', 'kind': 'any', 'unique': True}], ['{"a":[2,2]}', '{"a":"aa"}', '{"a":{"x":1}}']),
    ([{'field': 'n', 'kind': 'int', 'one_of': ['5', '7', '18446744073709551617']}],
     ['{"n":7}', '{"n":7.0}', '{"n":6}', '{"n":18446744073709551617}', '{"n":18446744073709551616}', '{"n":"7"}']),
    ([{'field': 'f', 'kind': 'float', 'allow_null': True, 'one_of': ['0.5', '2']}],
     ['{"f":null}', '{"f":2.0}', '{"f":2}', '{"f":0.25}', '{"f":"0.5"}']),
]

# The keys of the second batch, each with the corners a generator would rarely draw.
CRAFTED2 = [
    ([{'field': 'n', 'kind': 'int', 'gt': 5, 'lt': 7}], ['{"n":5}', '{"n":6}', '{"n":7}', '{"n":6.0}', '{"n":"6"}']),
    ([{'field': 'n', 'kind': 'float', 'gt': 2.5}], ['{"n":2.5}', '{"n":2.6}', '{"n":1e400}']),
    ([{'field': 'n', 'kind': 'int', 'lt': 9007199254740992}], ['{"n":9007199254740992}', '{"n":9007199254740991}', '{"n":9007199254740993}']),
    ([{'field': 'n', 'kind': 'any', 'gt': 0}], ['{"n":"x"}', '{"n":0}', '{"n":1}', '{"n":null}', '{"n":[]}']),
    ([{'field': 'c', 'kind': 'string', 'none_of': ['red', 'green']}], ['{"c":"red"}', '{"c":"blue"}', '{"c":"Red"}', '{"c":1}']),
    ([{'field': 'c', 'kind': 'any', 'none_of': ['1', 'x']}], ['{"c":"1"}', '{"c":1}', '{"c":"x"}', '{"c":null}', '{"c":["x"]}']),
    ([{'field': 'n', 'kind': 'int', 'none_of': ['5', 'x', '1e1']}], ['{"n":5}', '{"n":5.0}', '{"n":10}', '{"n":6}']),
    ([{'field': 'n', 'kind': 'int', 'none_of': ['x']}], ['{"n":5}', '{"n":0}']),
    ([{'field': 'c', 'kind': 'string', 'allow_null': True, 'none_of': ['a']}], ['{"c":null}', '{"c":"a"}', '{"c":"b"}']),
    ([{'field': 'c', 'kind': 'string', 'one_of': ['Red', 'green'], 'ignore_case': True}],
     ['{"c":"red"}', '{"c":"GREEN"}', '{"c":"blue"}', '{"c":1}']),
    ([{'field': 'c', 'kind': 'any', 'one_of': ['a'], 'ignore_case': True}], ['{"c":"A"}', '{"c":"b"}', '{"c":1}', '{"c":null}']),
    ([{'field': 'c', 'kind': 'string', 'none_of': ['Red'], 'ignore_case': True}], ['{"c":"RED"}', '{"c":"blue"}']),
    ([{'field': 's', 'kind': 'string', 'pattern': ('charset', '')}], ['{"s":""}', '{"s":"a"}', '{"s":"\\n"}']),
    ([{'field': 's', 'kind': 'string', 'pattern': ('contains', 'a.b')}], ['{"s":"xa.by"}', '{"s":"axb"}', '{"s":""}']),
    ([{'field': 's', 'kind': 'string', 'pattern': ('contains_any', 'x]é😀')}],
     ['{"s":"ax"}', '{"s":"a]"}', '{"s":"é"}', '{"s":"e"}', '{"s":"😀"}', '{"s":"😁"}', '{"s":""}']),
    ([{'field': 's', 'kind': 'string', 'pattern': ('contains_any', '')}], ['{"s":""}', '{"s":"a"}']),
    ([{'field': 's', 'kind': 'string', 'pattern': ('excludes', 'a.b')}], ['{"s":"xa.by"}', '{"s":"axb"}', '{"s":""}']),
    ([{'field': 's', 'kind': 'any', 'pattern': ('excludes', 'a')}], ['{"s":"a"}', '{"s":"b"}', '{"s":1}', '{"s":null}', '{"s":["a"]}']),
    ([{'field': 's', 'kind': 'string', 'pattern': ('excludes_any', 'x]é\n')}],
     ['{"s":"ab"}', '{"s":"ax"}', '{"s":"é"}', '{"s":"a\\nb"}', '{"s":"b\\n"}', '{"s":""}']),
    ([{'field': 's', 'kind': 'string', 'pattern': ('excludes_any', '')}], ['{"s":""}', '{"s":"a"}']),
    ([{'field': 's', 'kind': 'string', 'pattern': ('not_prefix', 'ab')}], ['{"s":"abc"}', '{"s":"cab"}', '{"s":""}']),
    ([{'field': 's', 'kind': 'string', 'pattern': ('not_suffix', 'ab')}], ['{"s":"cab"}', '{"s":"abc"}', '{"s":"ab\\n"}']),
    ([{'field': 's', 'kind': 'string', 'allow_null': True, 'pattern': ('not_prefix', 'a')}], ['{"s":null}', '{"s":"a"}', '{"s":"b"}']),
    ([{'field': 's', 'kind': 'string', 'none_of': ['xb'], 'pattern': ('excludes', 'q'),
       'patterns': [('prefix', 'x'), ('suffix', 'y'), ('contains', 'b'), ('excludes', 'z')]}],
     ['{"s":"xby"}', '{"s":"xbyy"}', '{"s":"xy"}', '{"s":"xbzy"}', '{"s":"xqby"}', '{"s":"xb"}']),
    ([{'field': 's', 'kind': 'any', 'allow_null': True, 'patterns': [('literal', 'x')]}], ['{"s":null}', '{"s":"x"}', '{"s":"y"}', '{"s":1}']),
    ([{'field': 's', 'kind': 'any', 'patterns': [('literal', 'x')]}], ['{"s":"x"}', '{"s":1}', '{"s":[]}', '{"s":{}}']),
    ([{'field': 's', 'kind': 'string', 'omit_empty': True, 'min_len': 3}], ['{"s":""}', '{"s":"ab"}', '{"s":"abc"}', '{"s":null}', '{"s":0}', '{"s":false}']),
    ([{'field': 'n', 'kind': 'int', 'omit_empty': True, 'min': 5}], ['{"n":0}', '{"n":-0}', '{"n":0.0}', '{"n":1}', '{"n":5}', '{"n":""}', '{"n":false}', '{"n":null}']),
    ([{'field': 'b', 'kind': 'bool', 'omit_empty': True, 'any_of': [{'field': '', 'kind': 'string'}]}], ['{"b":false}', '{"b":true}', '{"b":0}']),
    ([{'field': 'a', 'kind': 'array', 'omit_empty': True, 'min_len': 2}], ['{"a":[]}', '{"a":[1]}', '{"a":[1,2]}', '{"a":null}', '{"a":""}']),
    ([{'field': 'a', 'kind': 'array', 'omit_zero': True, 'min_len': 2}], ['{"a":[]}', '{"a":[1]}', '{"a":[1,2]}', '{"a":null}', '{"a":{}}']),
    ([{'field': 'o', 'kind': 'object', 'omit_zero': True, 'fields': [{'field': 'x', 'kind': 'int', 'required': True}]}],
     ['{"o":{}}', '{"o":{"y":1}}', '{"o":{"x":1}}', '{"o":[]}']),
    ([{'field': 'v', 'kind': 'any', 'omit_zero': True, 'min_len': 2, 'min': 3}],
     ['{"v":""}', '{"v":0}', '{"v":false}', '{"v":[]}', '{"v":{}}', '{"v":null}', '{"v":"a"}', '{"v":1}', '{"v":[1]}', '{"v":true}']),
    ([{'field': 'v', 'kind': 'any', 'any_of': [{'field': '', 'kind': 'int', 'min': 0}, {'field': '', 'kind': 'string', 'min_len': 2}]}],
     ['{"v":1}', '{"v":-1}', '{"v":"ab"}', '{"v":"a"}', '{"v":null}', '{"v":[]}']),
    ([{'field': 'v', 'kind': 'string', 'allow_null': True, 'any_of': [{'field': '', 'kind': 'string', 'pattern': ('prefix', 'a')}, {'field': '', 'kind': 'string', 'pattern': ('suffix', 'z')}]}],
     ['{"v":null}', '{"v":"ab"}', '{"v":"bz"}', '{"v":"b"}', '{"v":1}']),
    ([{'field': 'v', 'kind': 'any', 'any_of': [
        {'field': '', 'kind': 'object', 'fields': [{'field': 'x', 'kind': 'int', 'required': True}]},
        {'field': '', 'kind': 'array', 'min_len': 1, 'items': {'field': '', 'kind': 'string'}}]}],
     ['{"v":{"x":1}}', '{"v":{"y":1}}', '{"v":{"x":"s"}}', '{"v":["a"]}', '{"v":[]}', '{"v":[1]}', '{"v":1}']),
    ([{'field': 'a', 'kind': 'array', 'items': {'field': '', 'kind': 'any', 'any_of': [{'field': '', 'kind': 'int'}, {'field': '', 'kind': 'bool'}]}}],
     ['{"a":[1,true]}', '{"a":[1,"x",2]}', '{"a":[]}']),
    ([{'field': 'v', 'kind': 'any', 'omit_empty': True, 'any_of': [{'field': '', 'kind': 'int', 'min': 5}]}], ['{"v":0}', '{"v":""}', '{"v":1}', '{"v":5}', '{"v":"x"}']),
]


class Tok:
    """A JSON token written verbatim (numbers, raw string escapes)."""
    def __init__(self, text):
        self.text = text


def zstr(s):
    out = ['"']
    for b in s.encode('utf-8', 'surrogatepass'):
        c = chr(b)
        if c == '"':
            out.append('\\"')
        elif c == '\\':
            out.append('\\\\')
        elif c == '\n':
            out.append('\\n')
        elif c == '\r':
            out.append('\\r')
        elif c == '\t':
            out.append('\\t')
        elif 0x20 <= b < 0x7f:
            out.append(c)
        else:
            out.append('\\x%02x' % b)
    out.append('"')
    return ''.join(out)


# ── rules ────────────────────────────────────────────────────────────────────

PAT_SHAPES2 = ['literal', 'prefix', 'suffix', 'charset', 'contains', 'contains_any', 'excludes', 'excludes_any',
               'not_prefix', 'not_suffix']
NUM_ENUMS = [['5'], ['0', '2.5'], ['1', 'x'], ['1e1', '-1']]


def strip_alt(r):
    """An `any_of` alternative: nothing whose refusal the schema cannot state."""
    for key in ('min_bytes', 'max_bytes', 'ignore_case'):
        r.pop(key, None)
    if 'items' in r:
        strip_alt(r['items'])
    for f in r.get('fields', []):
        strip_alt(f)
    for a in r.get('any_of', []):
        strip_alt(a)
    return r


def add_new_keys(rng, r, depth):
    k = r['kind']
    if k in ('int', 'float', 'any'):
        if rng.random() < 0.3:
            r['gt'] = rng.choice(NUMS)
        if rng.random() < 0.3:
            r['lt'] = rng.choice(NUMS)
    if k in ('int', 'float') and rng.random() < 0.3:
        r['none_of'] = rng.choice(NUM_ENUMS)
    if k in ('string', 'any'):
        if rng.random() < 0.3:
            r['none_of'] = rng.choice(ENUMS)
        if rng.random() < 0.3 and ('one_of' in r or 'none_of' in r):
            r['ignore_case'] = True
        if rng.random() < 0.3:
            r['pattern'] = (rng.choice(PAT_SHAPES2), rng.choice(PAT_TEXTS))
        if rng.random() < 0.25:
            r['patterns'] = [(rng.choice(PAT_SHAPES2), rng.choice(PAT_TEXTS)) for _ in range(rng.randint(1, 3))]
    roll = rng.random()
    if roll < 0.25:
        r['omit_empty'] = True
    elif roll < 0.35:
        r['omit_zero'] = True
    if depth < 2 and rng.random() < 0.25:
        r['any_of'] = [strip_alt(gen_rule(rng, depth + 1, '', True)) for _ in range(rng.randint(1, 3))]


def gen_rule(rng, depth, field, new=False):
    r = {'field': field, 'kind': rng.choice(KINDS)}
    k = r['kind']
    if rng.random() < 0.5:
        r['required'] = True
    if rng.random() < 0.2:
        r['allow_null'] = True
    if k in ('int', 'float', 'any'):
        if rng.random() < 0.4:
            r['min'] = rng.choice(NUMS)
        if rng.random() < 0.4:
            r['max'] = rng.choice(NUMS)
    if k in ('string', 'array', 'any'):
        if rng.random() < 0.35:
            r['min_len'] = rng.randint(0, 4)
        if rng.random() < 0.35:
            r['max_len'] = rng.randint(0, 4)
    if k in ('string', 'any'):
        if rng.random() < 0.15:
            r['min_bytes'] = rng.randint(1, 6)
        if rng.random() < 0.15:
            r['max_bytes'] = rng.randint(1, 6)
        if rng.random() < 0.2:
            r['one_of'] = rng.choice(ENUMS)
        if rng.random() < 0.3:
            r['pattern'] = (rng.choice(['literal', 'prefix', 'suffix', 'charset']), rng.choice(PAT_TEXTS))
    if k in ('array', 'any') and depth < 2 and rng.random() < 0.5:
        r['items'] = gen_rule(rng, depth + 1, '', new)
    if k in ('object', 'any') and depth < 2 and rng.random() < 0.5:
        r['fields'] = gen_rules(rng, depth + 1, new)
    if new:
        add_new_keys(rng, r, depth)
    return r


def gen_rules(rng, depth, new=False):
    n = rng.randint(1, 3 if depth else 4)
    rules = [gen_rule(rng, depth, rng.choice(NAMES), new) for _ in range(n)]
    return rules


def znum(x):
    if isinstance(x, int) or (isinstance(x, float) and x.is_integer() and abs(x) < 2**53):
        return '%d' % x
    return repr(float(x))


def zrule(r):
    parts = ['.field = ' + zstr(r['field']), '.kind = .' + r['kind']]
    for key in ('required', 'allow_null', 'unique', 'ignore_case', 'omit_empty', 'omit_zero'):
        if r.get(key):
            parts.append('.%s = true' % key)
    for key in ('min', 'max', 'gt', 'lt'):
        if key in r:
            parts.append('.%s = %s' % (key, znum(r[key])))
    for key in ('min_len', 'max_len', 'min_bytes', 'max_bytes'):
        if key in r:
            parts.append('.%s = %d' % (key, r[key]))
    if 'one_of' in r:
        parts.append('.one_of = &.{ %s }' % ', '.join(zstr(s) for s in r['one_of']))
    if 'none_of' in r:
        parts.append('.none_of = &.{ %s }' % ', '.join(zstr(s) for s in r['none_of']))
    if 'pattern' in r:
        parts.append('.pattern = .{ .%s = %s }' % (r['pattern'][0], zstr(r['pattern'][1])))
    if 'patterns' in r:
        parts.append('.patterns = &.{ %s }' % ', '.join('.{ .%s = %s }' % (h, zstr(t)) for h, t in r['patterns']))
    if 'any_of' in r:
        parts.append('.any_of = &.{ %s }' % ', '.join('.{ %s }' % zrule(a) for a in r['any_of']))
    if 'items' in r:
        parts.append('.items = &.{ %s }' % zrule(r['items']))
    if 'fields' in r:
        parts.append('.fields = &.{ %s }' % ', '.join('.{ %s }' % zrule(f) for f in r['fields']))
    return ', '.join(parts)


# ── the export, as documented above `writeJsonSchema` ────────────────────────

END = '(?![\\s\\S])'  # the end of the text in every regex dialect (not `$`)


def regex(lead, text, tail, cls):
    special = '\\]^-[' if cls else '\\^$.|?*+()[]{}/'
    return lead + ''.join('\\' + c if c in special else c for c in text) + tail


def schema_num(x):
    if isinstance(x, float) and x.is_integer() and abs(x) < 2**53:
        return int(x)
    return x


def pattern_members(p, allow_null):
    how, text = p
    if how == 'literal':
        return {'enum': [text, None]} if allow_null else {'const': text}
    if how == 'prefix':
        return {'pattern': regex('^', text, '', False)}
    if how == 'suffix':
        return {'pattern': regex('', text, END, False)}
    if how == 'charset':
        return {'pattern': regex('^[', text, ']*' + END, True) if text else '^' + END}
    if how == 'contains':
        return {'pattern': regex('', text, '', False)}
    if how == 'contains_any':
        return {'pattern': regex('[', text, ']', True) if text else '[^\\s\\S]'}
    if how == 'excludes':
        return {'not': {'type': 'string', 'pattern': regex('', text, '', False)}}
    if how == 'excludes_any':
        return {'pattern': regex('^[^', text, ']*' + END, True)} if text else {}
    if how == 'not_prefix':
        return {'not': {'type': 'string', 'pattern': regex('^', text, '', False)}}
    if how == 'not_suffix':
        return {'not': {'type': 'string', 'pattern': regex('', text, END, False)}}
    raise AssertionError(how)


NEGATED = ('excludes', 'excludes_any', 'not_prefix', 'not_suffix')


def is_json_number(a):
    try:
        json.loads(a)
    except ValueError:
        return False
    return True


def rule_schema(r):
    s = {}
    k = r['kind']
    t = {'string': 'string', 'int': 'integer', 'float': 'number', 'bool': 'boolean', 'array': 'array',
         'object': 'object'}.get(k)
    if r.get('omit_empty') or r.get('omit_zero'):
        if t:
            s['type'] = [t, 'null']
        inner = {key: v for key, v in r.items() if key not in ('omit_empty', 'omit_zero')}
        empties = ['', 0, False, None] + ([[], {}] if r.get('omit_zero') else [])
        s['anyOf'] = [{'enum': empties}, rule_schema(inner)]
        return s
    if t:
        s['type'] = [t, 'null'] if r.get('allow_null') else t
    if 'min' in r:
        s['minimum'] = schema_num(r['min'])
    if 'max' in r:
        s['maximum'] = schema_num(r['max'])
    if 'gt' in r:
        s['exclusiveMinimum'] = schema_num(r['gt'])
    if 'lt' in r:
        s['exclusiveMaximum'] = schema_num(r['lt'])
    strings = k in ('string', 'any')
    arrays = k in ('array', 'any')
    cands = [v for v in (r.get('min_len'), (r['min_bytes'] + 3) // 4 if 'min_bytes' in r else None) if v is not None]
    min_chars = max(cands) if cands else None
    cands = [v for v in (r.get('max_len'), r.get('max_bytes')) if v is not None]
    max_chars = min(cands) if cands else None
    if strings and min_chars is not None:
        s['minLength'] = min_chars
    if arrays and 'min_len' in r:
        s['minItems'] = r['min_len']
    if strings and max_chars is not None:
        s['maxLength'] = max_chars
    if arrays and 'max_len' in r:
        s['maxItems'] = r['max_len']
    if arrays and r.get('unique'):
        s['uniqueItems'] = True
    if 'min_bytes' in r:
        s['x-minBytes'] = r['min_bytes']
    if 'max_bytes' in r:
        s['x-maxBytes'] = r['max_bytes']
    literal = r['pattern'][1] if r.get('pattern', ('',))[0] == 'literal' else None
    # On an int/float rule the entries are number texts, exported as numbers.
    numeric = k in ('int', 'float')
    entry = (lambda a: json.loads(a)) if numeric else (lambda a: a)
    folded = r.get('ignore_case') and not numeric
    one_of = None if folded else r.get('one_of')
    if folded:
        if 'one_of' in r:
            s['x-oneOfIgnoreCase'] = r['one_of']
        if 'none_of' in r:
            s['x-noneOfIgnoreCase'] = r['none_of']
    elif 'none_of' in r:
        refused = [entry(a) for a in r['none_of'] if not numeric or is_json_number(a)]
        if refused:
            s['not'] = {'enum': refused}
    if r.get('allow_null') and (one_of is not None or literal is not None):
        allowed = [entry(a) for a in one_of if literal is None or a == literal] if one_of is not None else [literal]
        s['enum'] = allowed + [None]
    elif one_of is not None:
        s['enum'] = [entry(a) for a in one_of]
    items = []
    if 'pattern' in r:
        if r['pattern'][0] in NEGATED:
            items.append(pattern_members(r['pattern'], r.get('allow_null')))
        elif not (r['pattern'][0] == 'literal' and r.get('allow_null')):
            s.update(pattern_members(r['pattern'], False))
    items += [pattern_members(p, r.get('allow_null')) for p in r.get('patterns', [])]
    if items:
        s['allOf'] = items
    if 'any_of' in r:
        s['anyOf'] = [rule_schema(a) for a in r['any_of']] + ([{'type': 'null'}] if r.get('allow_null') else [])
    if k in ('object', 'any') and 'fields' in r:
        fields_members(s, r['fields'])
    if k in ('array', 'any') and 'items' in r:
        s['items'] = rule_schema(r['items'])
    return s


def fields_members(s, rules):
    if not rules:
        return
    props = {}
    for r in rules:
        if r['field'] in props:
            continue
        same = [o for o in rules if o['field'] == r['field']]
        props[r['field']] = rule_schema(r) if len(same) == 1 else {'allOf': [rule_schema(o) for o in same]}
    s['properties'] = props
    req = []
    for r in rules:
        if r.get('required') and r['field'] not in req:
            req.append(r['field'])
    if req:
        s['required'] = req


def set_schema(rules):
    s = {'type': 'object'}
    fields_members(s, rules)
    return s


# ── documents ────────────────────────────────────────────────────────────────

def gen_value(rng, r, depth):
    """A value aimed at rule `r`: mostly its own type near its bounds, sometimes anything."""
    if r is not None and r.get('any_of') and rng.random() < 0.5:
        return gen_value(rng, rng.choice(r['any_of']), depth)
    roll = rng.random()
    if roll < 0.08:
        return None
    if roll < 0.25 or r is None:
        return gen_any(rng, depth)
    k = r['kind']
    if k == 'any':
        k = rng.choice(['string', 'int', 'float', 'array', 'object', 'bool'])
    if k == 'string':
        pool = list(STRINGS)
        if 'one_of' in r:
            pool += r['one_of'] * 3
        if 'pattern' in r:
            t = r['pattern'][1]
            pool += [t, t + 'x', 'x' + t, t + t, t + '\n', t[:-1], t.upper()]
        for t in [t for _, t in r.get('patterns', [])] + r.get('none_of', []):
            pool += [t, t + 'x', 'x' + t, t.upper()]
        if r.get('ignore_case'):
            pool += [t.upper() for t in r.get('one_of', [])] * 3
        return rng.choice(pool)
    if k in ('int', 'float'):
        pool = list(NUM_TOKENS)
        pool += [a for a in r.get('none_of', []) if is_json_number(a)]
        for key in ('min', 'max', 'gt', 'lt'):
            if key in r:
                b = r[key]
                for d in (-1, 0, 1, -0.5, 0.5):
                    pool.append(znum(b + d) if not (isinstance(b, float) and b >= 1e15) else znum(b))
        return Tok(rng.choice(pool))
    if k == 'bool':
        return rng.choice([True, False])
    if k == 'array':
        n = rng.choice([0, 1, 2, 3, 4, 5]) if depth < 3 else 0
        if 'min_len' in r and rng.random() < 0.5:
            n = max(0, r['min_len'] + rng.choice([-1, 0]))
        if 'max_len' in r and rng.random() < 0.5:
            n = r['max_len'] + rng.choice([0, 1])
        return [gen_value(rng, r.get('items'), depth + 1) for _ in range(n)]
    if k == 'object':
        return gen_object(rng, r.get('fields') or [], depth + 1)
    raise AssertionError(k)


def gen_any(rng, depth):
    c = rng.randrange(7)
    if c == 0:
        return rng.choice(STRINGS)
    if c == 1:
        return Tok(rng.choice(NUM_TOKENS))
    if c == 2:
        return rng.choice([True, False])
    if c == 3:
        return None
    if c == 4 and depth < 3:
        return [gen_any(rng, depth + 1) for _ in range(rng.randint(0, 2))]
    if c == 5 and depth < 3:
        return {rng.choice(NAMES): gen_any(rng, depth + 1)}
    if rng.random() < 0.15:
        return Tok('"\\ud800"')
    return Tok(rng.choice(['"a\\u0000b"', '"\\u00e9"', '"\\uD83D\\uDE00"']))


def gen_object(rng, rules, depth):
    o = {}
    for r in rules:
        if r['field'] in o or rng.random() < 0.15:
            continue
        o[r['field']] = gen_value(rng, r, depth)
    if rng.random() < 0.2:
        o['extra'] = gen_any(rng, depth)
    return o


def dump(v):
    if isinstance(v, Tok):
        return v.text
    if v is None or isinstance(v, bool):
        return json.dumps(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return '[' + ','.join(dump(x) for x in v) + ']'
    return '{' + ','.join(json.dumps(k, ensure_ascii=False) + ':' + dump(x) for k, x in v.items()) + '}'


def gen_doc(rng, rules):
    roll = rng.random()
    if roll < 0.04:
        return dump(gen_any(rng, 1))
    return dump(gen_object(rng, rules, 0))


# ── verdicts ─────────────────────────────────────────────────────────────────

def py_verdict(schema, doc):
    try:
        inst = json.loads(doc)
    except ValueError:
        return None
    return jsonschema.Draft202012Validator(schema).is_valid(inst)


def ajv_verdicts(cases):
    lines = ''.join(json.dumps({'schema': s, 'doc': d}) + '\n' for s, d in cases)
    run = subprocess.run(['bun', os.path.join(HERE, 'ajv_verdicts.js')], input=lines, capture_output=True, text=True)
    if run.returncode != 0:
        sys.exit('ajv_verdicts.js under bun failed (%d): %s' % (run.returncode, run.stderr.strip()))
    out = run.stdout.split('\n')
    ver = out[0]
    res = []
    for v in out[1:1 + len(cases)]:
        res.append(None if v == 'E' else v == '1')
    assert len(res) == len(cases)
    return ver, res


def has_surrogate(v):
    if isinstance(v, str):
        return any(0xD800 <= ord(c) <= 0xDFFF for c in v)
    if isinstance(v, list):
        return any(has_surrogate(x) for x in v)
    if isinstance(v, dict):
        return any(has_surrogate(k) or has_surrogate(x) for k, x in v.items())
    return False


def has_nonfinite(v):
    if isinstance(v, float):
        return not math.isfinite(v)
    if isinstance(v, list):
        return any(has_nonfinite(x) for x in v)
    if isinstance(v, dict):
        return any(has_nonfinite(x) for x in v.values())
    return False


def bytes_ok(rules, v):
    """False when a `min_bytes`/`max_bytes` the schema cannot state refuses a string in `v`."""
    if not isinstance(v, dict):
        return True
    for r in rules:
        if r['field'] in v and not rule_bytes_ok(r, v[r['field']]):
            return False
    return True


def omitted(r, v):
    """`omit_empty`/`omit_zero` skip `v` for this rule: nothing else is asked of it."""
    if not (r.get('omit_empty') or r.get('omit_zero')):
        return False
    k = r['kind']
    if v is None:
        return True
    if isinstance(v, bool):
        return not v and k in ('bool', 'any')
    if isinstance(v, str):
        return v == '' and k in ('string', 'any')
    if isinstance(v, (int, float)):
        return v == 0 and k in ('int', 'float', 'any')
    if isinstance(v, list):
        return bool(r.get('omit_zero')) and not v and k in ('array', 'any')
    return bool(r.get('omit_zero')) and not v and k in ('object', 'any')


def rule_case_ok(r, v):
    """False when `ignore_case` lists the schema only annotates refuse something in `v`."""
    k = r['kind']
    if omitted(r, v) or (v is None and r.get('allow_null')):
        return True
    if r.get('ignore_case') and k in ('string', 'any'):
        if isinstance(v, str):
            low = v.lower()
            if 'one_of' in r and low not in [a.lower() for a in r['one_of']]:
                return False
            if 'none_of' in r and low in [a.lower() for a in r['none_of']]:
                return False
        elif 'one_of' in r:
            return False
    if isinstance(v, list) and k in ('array', 'any') and 'items' in r:
        return all(rule_case_ok(r['items'], x) for x in v)
    if isinstance(v, dict) and k in ('object', 'any') and 'fields' in r:
        return case_ok(r['fields'], v)
    return True


def case_ok(rules, v):
    if not isinstance(v, dict):
        return True
    return all(rule_case_ok(r, v[r['field']]) for r in rules if r['field'] in v)


def rule_bytes_ok(r, v):
    k = r['kind']
    if omitted(r, v):
        return True
    if isinstance(v, str) and k in ('string', 'any'):
        n = len(v.encode('utf-8'))
        return not (('min_bytes' in r and n < r['min_bytes']) or ('max_bytes' in r and n > r['max_bytes']))
    if isinstance(v, list) and k in ('array', 'any') and 'items' in r:
        return all(rule_bytes_ok(r['items'], x) for x in v)
    if isinstance(v, dict) and k in ('object', 'any') and 'fields' in r:
        return bytes_ok(r['fields'], v)
    return True


def decide(rules, schema, doc, py, js):
    """`want` and its class for one case."""
    inst = json.loads(doc)
    if has_surrogate(inst):
        return False, 'LONE_SURROGATE'
    cls = ''
    want = py
    if py != js:
        if has_nonfinite(inst):
            want, cls = py, 'F64_OVERFLOW'
        elif jsonschema.Draft202012Validator(json.loads(json.dumps(schema), parse_int=float)).is_valid(
                json.loads(doc, parse_int=float)) == js:
            want, cls = py, 'F64_PRECISION'
        else:
            return None, 'UNDECIDED'
    if want and not bytes_ok(rules, inst):
        return False, 'BYTES'
    if want and not case_ok(rules, inst):
        return False, 'IGNORE_CASE'
    return want, cls


def main():
    rng = random.Random(SEED)
    sets = [rules for rules, _ in CRAFTED] + [gen_rules(rng, 0) for _ in range(N_SETS)]
    first_batch = len(sets)
    rng2 = random.Random(SEED2)
    sets += [rules for rules, _ in CRAFTED2] + [gen_rules(rng2, 0, True) for _ in range(N_SETS2)]
    schemas = [set_schema(r) for r in sets]
    cases = []
    for i, (_, docs) in enumerate(CRAFTED):
        cases += [(i, d) for d in docs]
    for i, rules in enumerate(sets[len(CRAFTED):first_batch], len(CRAFTED)):
        seen = set()
        for _ in range(DOCS_PER_SET):
            d = gen_doc(rng, rules)
            if d in seen:
                continue
            seen.add(d)
            cases.append((i, d))
    for i, (_, docs) in enumerate(CRAFTED2, first_batch):
        cases += [(i, d) for d in docs]
    for i, rules in enumerate(sets[first_batch + len(CRAFTED2):], first_batch + len(CRAFTED2)):
        seen = set()
        for _ in range(DOCS_PER_SET):
            d = gen_doc(rng2, rules)
            if d in seen:
                continue
            seen.add(d)
            cases.append((i, d))
    ver, js = ajv_verdicts([(schemas[i], d) for i, d in cases])
    rows = []
    for (i, d), j in zip(cases, js):
        p = py_verdict(schemas[i], d)
        want, cls = decide(sets[i], schemas[i], d, p, j)
        rows.append((i, d, p, j, want, cls))

    o = []
    o.append('// SPDX-License-Identifier: MIT')
    o.append('// GENERATED by modules/validate/tools/schema_oracle.py (Python %s, jsonschema %s, ajv %s, bun %s)'
             ' -- do not hand-edit.' % (platform.python_version(), pkg_version('jsonschema'), ver,
                                       subprocess.run(['bun', '--version'], capture_output=True, text=True).stdout.strip()))
    o.append('//! Rule sets, the schema each must export, and python-jsonschema / ajv verdicts on documents,')
    o.append('//! replayed by `schema_oracle_test.zig`. Regenerate with the command in the script\'s docstring.')
    o.append('')
    o.append('const Rule = @import("root.zig").Rule;')
    o.append('')
    o.append('/// `schema`: the JSON Schema `writeJsonSchema(rules)` must export (compared as JSON values).')
    o.append('pub const RuleSet = struct { rules: []const Rule, schema: []const u8 };')
    o.append('/// `py`/`ajv`: each validator\'s verdict on `doc` against the set\'s schema, null = it refused')
    o.append('/// the document (py) or the schema (ajv). `want`: what `validateJson` must answer; `class`')
    o.append('/// names the rule in tools/schema_oracle.py that decided it when it is not their common answer.')
    o.append('pub const Case = struct { set: u16, doc: []const u8, py: ?bool, ajv: ?bool, want: ?bool, class: []const u8 };')
    o.append('')
    o.append('/// Every class `want` was decided by, as the generator lists them.')
    o.append('pub const classes = [_][]const u8{ %s };' % ', '.join(zstr(c) for c in CLASSES))
    o.append('')
    o.append('pub const sets = [_]RuleSet{')
    for rules, schema in zip(sets, schemas):
        o.append('    .{ .rules = &.{ %s }, .schema = %s },' % (', '.join('.{ %s }' % zrule(r) for r in rules),
                                                             zstr(json.dumps(schema, ensure_ascii=False))))
    o.append('};')
    o.append('')
    o.append('pub const cases = [_]Case{')

    def zb(b):
        return 'null' if b is None else ('true' if b else 'false')
    for i, d, p, j, want, cls in rows:
        o.append('    .{ .set = %d, .doc = %s, .py = %s, .ajv = %s, .want = %s, .class = %s },' % (
            i, zstr(d), zb(p), zb(j), zb(want), zstr(cls)))
    o.append('};')
    text = '\n'.join(o) + '\n'
    # zig fmt's layout, so the committed file passes the pre-commit hook and `--check` compares like with like.
    text = subprocess.run(['zig', 'fmt', '--stdin'], input=text, capture_output=True, text=True, check=True).stdout

    if '--check' in sys.argv:
        path = os.path.join(HERE, '..', 'src', 'schema_oracle_vectors.zig')
        with open(path, encoding='utf-8') as f:
            old = f.read()
        strip = lambda t: t.split('\n', 2)[2]
        if strip(old) != strip(text):
            sys.stderr.write('schema_oracle: committed vectors differ from a fresh run\n')
            sys.exit(1)
        sys.stderr.write('schema_oracle: vectors fresh (%d sets, %d cases)\n' % (len(sets), len(rows)))
        return
    sys.stdout.write(text)
    from collections import Counter
    c = Counter(cls for *_, cls in rows)
    sys.stderr.write('%d sets, %d cases; classes: %s\n' % (len(sets), len(rows), dict(c)))


if __name__ == '__main__':
    main()
