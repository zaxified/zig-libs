#!/usr/bin/env python3
"""Writes the oracle's cases to stdout, one ["kind","input"] per line. Deterministic.

Kinds starting with "x-" are the departures from ruma listed in the module's SPEC:
the Zig test requires both sides to differ there, and to agree everywhere else.
"""
import json, random

R = random.Random(20261212)
out = []
add = lambda kind, text: out.append((kind, text))

# ── canonical JSON ──────────────────────────────────────────────────────────
for t in ['{}', '[]', 'null', 'true', 'false', '""', '0', '-1', ' 7 ', '\t[\r\n1 , 2 ]\n',
          '{"b":"2","a":"1"}', '{"one":1,"two":"Two"}', '{"本":2,"日":1}', '{"a":"\\u65E5"}',
          '{"a":{"z":[{"y":1,"x":2}],"b":null},"":0}', '"\\u0000\\u001f\\u007f\\/\\b\\f\\n\\r\\t\\"\\\\"',
          '"\\ud83d\\ude00"', '"\\ud800"', '"\\ude00\\ud83d"', '"\\uD83Dx"', '{"a":1,"a":2}', '{"a":1,"\\u0061":2}',
          '{"\\ud83d\\ude00":1,"\\uff61":2,"aa":3,"a":4}',
          '9007199254740991', '-9007199254740991', '9007199254740992', '-9007199254740992',
          '9223372036854775807', '9223372036854775808', '-9223372036854775808', '18446744073709551616',
          '1.5', '1e400', '1e-2', '0.1', '9007199254740991.4', '123456789012345678901234567890',
          '', ' ', '{', '}', '[1,]', '{"a":1,}', '{"a"}', '{a:1}', "{'a':1}", '01', '-', '+1', '1.', '.5', '1e', '0x10',
          'nul', 'True', 'NaN', 'Infinity', '"\t"', '"a', '"\\x"', '"\\u12"', '{}{}', '[1 2]', '// c\n1', '﻿1',
          '[' * 127 + ']' * 127, '[' * 128 + ']' * 128, '{"a":' * 127 + '1' + '}' * 127, '{"a":' * 128 + '1' + '}' * 128]:
    add('canon', t)
for t in ['-0', '1e10', '1E+2', '10.0', '-5.0e1', '1200e-2', '0.0', '{"a":-0,"b":1e10}', '9007199254740991.0']:
    add('x-canon', t)

CHARS = ['a', 'b', 'Z', '0', ' ', '/', '"', '\\', '\x00', '\x08', '\x0b', '\x1f', '\x7f', 'é', '日', ' ', '￿', '\U0001f600', '\U0010ffff']
def text():
    return ''.join(R.choice(CHARS) for _ in range(R.randrange(6)))
def value(depth):
    k = R.randrange(8 if depth else 5)
    if k == 0: return None
    if k == 1: return R.random() < .5
    if k == 2: return R.choice([0, 1, -1, 2**53 - 1, 1 - 2**53, R.randrange(-2**40, 2**40)])
    if k <= 4: return text()
    if k == 5: return [value(depth - 1) for _ in range(R.randrange(4))]
    return {text(): value(depth - 1) for _ in range(R.randrange(6))}
def spell(v):
    """JSON text of v with random white space and escapes."""
    ws = lambda: R.choice(['', '', '', ' ', '\n', '\t '])
    def s(t):
        r = ''
        for c in t:
            if c in '"\\' or c < ' ' or R.random() < .3:
                u = c.encode('utf-16-be').hex()
                r += ''.join('\\u' + (u[i:i+4].upper() if R.random() < .5 else u[i:i+4]) for i in range(0, len(u), 4))
            else: r += c
        return '"' + r + '"'
    if isinstance(v, str): b = s(v)
    elif isinstance(v, list): b = '[' + ','.join(spell(x) for x in v) + ws() + ']'
    elif isinstance(v, dict): b = '{' + ','.join(ws() + s(k) + ws() + ':' + spell(x) for k, x in v.items()) + ws() + '}'
    else: b = json.dumps(v)
    return ws() + b + ws()
for _ in range(150): add('canon', spell(value(4)))
for _ in range(60):  # damaged text: the two parsers must refuse the same documents
    t = list(spell(value(3)))
    for _ in range(R.randrange(1, 3)):
        i = R.randrange(len(t) + 1)
        if t and i < len(t) and R.random() < .5: del t[i]
        else: t.insert(i, R.choice('{}[],:"\\0x -'))
    add('canon', ''.join(t))

# ── signed JSON ─────────────────────────────────────────────────────────────
for t in ['{}', '{"one":1,"two":"Two"}', '[]', '1', '{"signatures":{},"unsigned":{},"a":1}',
          '{"unsigned":1,"signatures":{"x":{"ed25519:1":"y"}},"a":{"signatures":1,"unsigned":2}}',
          '{"signatures":{"domain":{"ed25519:0":"kept","ed25519:1":"replaced"}}}']:
    add('signed-bytes', t); add('sign', t)
for t in ['{"signatures":1}', '{"signatures":{"domain":1}}', '{"signatures":null}', '{"signatures":[]}']: add('sign', t)
for _ in range(25):
    v = {text(): value(3) for _ in range(4)}
    if R.random() < .5: v['unsigned'] = value(2)
    if R.random() < .5: v['signatures'] = {'other:8448': {'ed25519:a_b': 'AAAA'}}
    t = spell(v)
    add('signed-bytes', t); add('sign', t)

# ── identifiers ─────────────────────────────────────────────────────────────
servers = ['matrix.org', 'matrix.org:8888', '1.2.3.4', '1.2.3.4:1234', '[1234:5678::abcd]', '[1234:5678::abcd]:5678',
           '999.1.1.1', 'EXAMPLE.org', 'a-b.c', '-', '.', 'a:0', 'a:65535', 'a:00080', '[::]', '[::1]:1', '[::ffff:1.2.3.4]',
           'x' * 255, 'x' * 255 + ':12345',
           '', ':80', 'a:', 'a:65536', 'a:8x', 'a:-1', 'a: 1', 'a_b', 'a b', 'é.org', 'a/b', '[::1', '::1', '[]', '[1.2.3.4]',
           '[::1]x', '[::1]:', '[::1%eth0]', '[1:2:3:4:5:6:7:8:9]', '[12345::]', 'a:80:80', 'a\x00', 'x' * 262]
for s in servers: add('server', s)
for s in ['a:+80', 'a:000080', 'x' * 256, 'x' * 261]: add('x-server', s)
locals_ = ['a', 'john.doe', 'a-._=/+0', 'A', 'é', ' ', '', '日本', '@', '#x', 'a\x00', '\U0001f600', '"', '~', '\x7f', '\x01']
for l in locals_:
    for s in ['b', 'example.com:8448', '[::1]:2', 'b c', '']:
        add('user', f'@{l}:{s}'); add('alias', f'#{l}:{s}')
for t in ['', '@', '@a', 'a:b', '#a:b', '@a:b:c', '@' + 'a' * 252 + ':b', '@' + 'a' * 253 + ':b', '@' + 'é' * 126 + ':b', '@' + 'é' * 127 + ':b']:
    add('user', t); add('alias', t.replace('@', '%').replace('#', '@').replace('%', '#'))
for t in ['!a:b', '!a', '!a:not a server', '!a\x00', '', 'a', '$a', '!' + 'a' * 254, '!' + 'a' * 255, '!é:b', '!a:b:c']: add('room', t)
add('x-room', '!')
for t in ['$a:b', '$a', '$acR1l0raoZnm60CBwAVgqbZqoO/mYU81xysh1u7XcJk', '', '!a', 'a', '$' + 'a' * 254, '$a:not a server', '$a:']: add('event', t)
for t in ['$', '$' + 'a' * 255, '$a\x00']: add('x-event', t)
for t in ['mxc://example.org/a', 'mxc://example.org:8448/SEsf_-9', 'mxc://[::1]/a', 'mxc://a', 'mxc:///b', 'http://a/b', 'mxc://a/b/c',
          'mxc://a/..', 'mxc://a/b?c', 'mxc://a/é', 'mxc://a b/c', 'MXC://a/b', '']: add('mxc', t)
add('x-mxc', 'mxc://a/')

for kind, t in out: print(json.dumps([kind, t], ensure_ascii=True))
