#!/usr/bin/env python3
"""Cases for the `matrix:` URI and `matrix.to` oracle, one ["kind","input"] per line. Deterministic.

Kinds: muri (matrix: URI), mto (matrix.to link). Kinds starting with "x-" are the departures
listed in the module's SPEC; the Zig test requires both sides to differ there, and to agree elsewhere.
"""
import json, random
from urllib.parse import quote

R = random.Random(20261213)
out = []
add = lambda kind, text: out.append((kind, text))

# ── the specification's examples and their variants ─────────────────────────
for t in ['matrix:r/somewhere:example.org', 'matrix:roomid/somewhere:example.org?via=elsewhere.ca',
          'matrix:roomid/somewhere:example.org/e/event?via=elsewhere.ca', 'matrix:roomid/somewhere:example.org/e/event:example.org',
          'matrix:u/alice:example.org?action=chat', 'matrix:roomid/somewhere:example.org?action=join&via=a.org&via=b.org:8448',
          'matrix:r/somewhere:example.org/e/event', 'matrix:u/alice:example.org', 'matrix:roomid/a:b?via=x.org&action=join',
          'matrix:user/a:b', 'matrix:room/a:b', 'matrix:room/a:b/event/c', 'matrix:roomid/a:b/event/c', 'matrix:r/a:b/e/c',
          'MATRIX:u/a:b', 'Matrix:u/a:b', 'matrix:u/a:b/', 'matrix:/u/a:b', 'matrix:/u/a:b/', 'matrix://auth.example/u/a:b',
          'matrix://auth.example/roomid/a:b/e/c?via=x', 'matrix:///u/a:b', 'matrix:u/a:b#fragment', 'matrix:u/a:b?via=x#frag',
          'matrix:u/%61lice:example.org', 'matrix:u/alice%3Aexample.org', 'matrix:u/alice:example.org?via=a%2Eb',
          'matrix:u/alice:example.org?v%69a=a.b', 'matrix:u/a:b?action=chat&action=chat', 'matrix:u/a:b?action=join&action=chat',
          'matrix:u/a:b?action=wave', 'matrix:u/a:b?action=', 'matrix:u/a:b?action', 'matrix:u/a:b?&via=x&', 'matrix:u/a:b?',
          'matrix:u/a:b?via=x&&via=y', 'matrix:u/a:b?via=[::1]:80', 'matrix:u/a:b?via=x?y', 'matrix:u/a:b?foo=bar', 'matrix:u/a:b?foo=bar&via=x',
          'matrix:u/a:b?via=x%00', 'matrix:u/a:b?via=x+y', 'matrix:u/a:b?via=',
          'matrix:u/%C3%A9:b', 'matrix:r/Zig%20lid%C3%A9:b', 'matrix:u/%2F:b', 'matrix:roomid/a%2Fb:c', 'matrix:roomid/%E0%A4%A:b',
          'matrix:u/%FF:b', 'matrix:u/%C3:b', 'matrix:u/%00:b', 'matrix:u/a%00:b',
          'matrix:u/é:b', 'matrix:r/日本:b', 'matrix:roomid/a:b/e/ev/', 'matrix:roomid/a:b/e',
          'matrix:e/ev/roomid/r:b', 'matrix:e/ev', 'matrix:u/a:b/e/ev', 'matrix:roomid/a:b/u/c:d', 'matrix:roomid/a:b/roomid/c:d',
          'matrix:u/a:b/r/c:d', 'matrix:u', 'matrix:u/', 'matrix:', 'matrix:/', 'matrix://', 'matrix://auth', 'matrix://auth/', 'matrix:x/a:b',
          'matrix:u/a', 'matrix:u/a:', 'matrix:roomid/', 'matrix:roomid/x/e/', 'matrix:u/a:b/c/d/e', 'matrix:u//a:b', 'matrix:u/a:b//e/c',
          'matrix:U/a:b', 'matrix:u/a:b c', 'matrix:u/a:b\n', 'matrix: u/a:b', ' matrix:u/a:b', 'matrix:u/a:b ',
          'http:u/a:b', 'u/a:b', '', 'matrix', 'matrix:u/@a:b', 'matrix:r/#a:b', 'matrix:roomid/!a:b', 'matrix:e/$a',
          'matrix:u/a:b%', 'matrix:u/a:b%4', 'matrix:u/a:b%zz', 'matrix:u/a:b?via=a%2', 'matrix:u/a:b?action=%zz',
          'matrix:roomid/a:b/e/c:d', 'matrix:roomid/a:b/e/c:not%20a%20server', 'matrix:u/a:' + 'x' * 256]:
    add('muri', t)
for t in ['https://matrix.to/#/%23somewhere:example.org', 'https://matrix.to/#/!somewhere:example.org?via=elsewhere.ca',
          'https://matrix.to/#/!somewhere:example.org/$event:example.org?via=elsewhere.ca', 'https://matrix.to/#/@alice:example.org',
          'https://matrix.to/#/%23somewhere%3Aexample.org', 'https://matrix.to/#/%21somewhere%3Aexample.org?via=elsewhere.ca',
          'https://matrix.to/#/%21somewhere%3Aexample.org/%24event%3Aexample.org?via=elsewhere.ca', 'https://matrix.to/#/%40alice%3Aexample.org',
          'https://matrix.to/#/#somewhere:example.org', 'https://matrix.to/#/#somewhere:example.org/', 'https://matrix.to/#/#a:b/$e:c?via=x',
          'https://matrix.to/#/%23a:b/%24e', 'https://matrix.to/#/!a:b/$e', 'https://matrix.to/#/!a:b/$e/', 'https://matrix.to/#//!a:b',
          'https://matrix.to/#/!a:b?via=x&via=y', 'https://matrix.to/#/!a:b?via=x&&via=y', 'https://matrix.to/#/!a:b?', 'https://matrix.to/#/!a:b?&',
          'https://matrix.to/#/!a:b?via=x?y', 'https://matrix.to/#/!a:b?via=x?', 'https://matrix.to/#/!a:b?action=join', 'https://matrix.to/#/!a:b?foo=1',
          'https://matrix.to/#/!a:b?via', 'https://matrix.to/#/!a:b?via=', 'https://matrix.to/#/!a:b?via=x+y', 'https://matrix.to/#/!a:b?v%69a=x',
          'https://matrix.to/#/!a:b?via=a%2Eb', 'https://matrix.to/#/!a:b?via=a%2', 'https://matrix.to/#/!a:b/?via=x',
          'https://matrix.to/#/%2Bexample%3Aexample.org', 'https://matrix.to/#/+example:example.org', 'https://matrix.to/#/$e:b', 'https://matrix.to/#/%24e',
          'https://matrix.to/#/!a:b/@u:c', 'https://matrix.to/#/$e/!a:b', 'https://matrix.to/#/$e/#a:b', 'https://matrix.to/#/!a:b/!c:d', 'https://matrix.to/#/!a:b/$e/x',
          'https://matrix.to/#/', 'https://matrix.to/#', 'https://matrix.to/', 'https://matrix.to', 'http://matrix.to/#/@a:b', 'https://Matrix.to/#/@a:b',
          'HTTPS://matrix.to/#/@a:b', 'https://matrix.to/#/@a:b ', ' https://matrix.to/#/@a:b', 'https://matrix.to/#/@a b:c',
          'https://matrix.to/#/@a:b/#/@c:d', 'https://matrix.to/#/!a%2Fb:c', 'https://matrix.to/#/!a/b:c', 'https://matrix.to/#/@é:b', 'https://matrix.to/#/@%C3%A9:b',
          'https://matrix.to/#/@%FF:b', 'https://matrix.to/#/@a%00:b', 'https://matrix.to/#/@a:b%', 'https://matrix.to/#/@a:b%zz', 'https://matrix.to/#/@a',
          'https://matrix.to/#/@a:', 'https://matrix.to/#/!a', 'https://matrix.to/#/!', 'https://matrix.to/#/$', 'https://matrix.to/#/!a:b/$',
          'https://matrix.to/#//$e', 'https://matrix.to/#/!a:b//', 'https://matrix.to/#/!a:b//$e', 'https://matrix.to/#/x', 'https://matrix.to/#/%',
          'https://matrix.to/#/!a:b/$e:not a server', 'https://matrix.to/#/!a:b/$e:c?via=[::1]:80']:
    add('mto', t)

# ── generated: identifiers with awkward characters, every spelling ──────────
CH = ['a', 'Z', '0', ' ', '/', '"', '\\', '%', '#', '?', '&', '=', '+', '<', '>', '`', '{', '}', '[', ']', '|', '~', '!', '$', '@', ':', '\x01', '\x7f', 'é', '日', '\U0001f600']
def word(n=6): return ''.join(R.choice(CH) for _ in range(R.randrange(n)))
def server():
    return R.choice(['matrix.org', 'a.b', 'x-y.example:8448', '1.2.3.4', '[::1]', '[1234:5678::abcd]:5678', 'EXAMPLE.org', 'a:00080'])
def pct(s, safe=''): return quote(s, safe=safe, errors='surrogatepass')
def enc(s):
    mode = R.randrange(4)
    if mode == 0: return pct(s, ':!$@')
    if mode == 1: return pct(s, ':')
    if mode == 2: return ''.join('%%%02X' % b for b in s.encode())
    return ''.join(c if (c.isalnum() and c.isascii()) or R.random() < .5 else pct(c) for c in s)
def ident(sigil):
    loc = word().replace(':', '').replace('\x00', '')
    return sigil + loc + ':' + server()
def query(kinds):
    parts = []
    for _ in range(R.randrange(0, 4)):
        k = R.choice(kinds)
        if k == 'via': parts.append('via=' + R.choice([server(), pct(server()), word(3)]))
        elif k == 'action': parts.append('action=' + R.choice(['join', 'chat', 'jo%69n', 'wave', 'a%26b', '']))
        else: parts.append(R.choice(['foo=bar', 'x', '']))
    return ('?' + '&'.join(parts)) if parts or R.random() < .1 else ''
for _ in range(300):
    shape = R.choice(['user', 'room', 'alias', 'event', 'event', 'event-alias'])
    if shape == 'user': segs = [('u', ident('@'))]
    elif shape == 'room': segs = [('roomid', ident('!'))]
    elif shape == 'alias': segs = [('r', ident('#'))]
    else: segs = [('roomid' if shape == 'event' else 'r', ident('!' if shape == 'event' else '#')), ('e', '$' + word(8) + R.choice(['', ':' + server()]))]
    path = '/'.join(t + '/' + enc(i[1:]) for t, i in segs)
    prefix = R.choice(['matrix:', 'matrix:', 'matrix:', 'matrix://auth/', 'MATRIX:'])
    add('muri', prefix + path + R.choice(['', '', '', '/']) + query(['via', 'via', 'action', 'other']) + R.choice(['', '', '#f']))
    to_ids = [i for _, i in segs]
    path = '/'.join(enc(i) if R.random() < .7 else i for i in to_ids)
    add('mto', 'https://matrix.to/#/' + path + R.choice(['', '/']) + query(['via', 'via', 'other']))
for _ in range(120):  # damage
    kind, text = R.choice(out[-600:])
    t = list(text)
    for _ in range(R.randrange(1, 3)):
        i = R.randrange(len(t) + 1)
        if t and i < len(t) and R.random() < .5: del t[i]
        else: t.insert(i, R.choice('/?&=%#:@!$ \x00é[]'))
    add(kind, ''.join(t))

for kind, t in out: print(json.dumps([kind, t], ensure_ascii=True))
