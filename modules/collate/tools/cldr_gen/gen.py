# SPDX-License-Identifier: MIT
"""Generate `src/root_table.zig` (the CLDR root collation: allkeys_CLDR.txt) and
`src/tailorings.zig` (the CLDR "standard" tailorings this module applies) from CLDR data.

    tools/cldr_gen/fetch.sh 46                         # into tools/cldr_gen/data/ (gitignored)
    python3 -I tools/cldr_gen/gen.py --cldr tools/cldr_gen/data/46 --ucd tools/cldr_gen/data/ucd16 -out src
    python3 -I tools/cldr_gen/gen.py --cldr tools/cldr_gen/data/46 --ucd tools/cldr_gen/data/ucd16 -check src

Reads allkeys_CLDR.txt, collation/*.xml (CLDR release 46), and PropList.txt, Blocks.txt,
DerivedGeneralCategory.txt of UCD 16.0.0 (the implicit weights of UTS #10 §10.1.3). Rule strings
are normalized with Python's `unicodedata`, which must be Unicode 16.0.0 (Python 3.14), the
version of the data. Needs `zig` on PATH only for `zig fmt --stdin`. The data are Unicode's
(Unicode License v3, see the module's NOTICE); the encoding and this code are ours.

Weights. A root collation element [p.s.t] keeps its integers in `root_table.zig` (p 16 bits, s 9,
t 5, one bit for "variable"). At run time each non-zero weight w becomes (w << 8) | 0x80, which
leaves 127 places after it (and 127 before) for tailored weights: a tailored primary after the
root primary P is (P << 8) | 0x80 + 1 + i, i its place in the gap. Secondary and tertiary
tailorings do the same within the weights of their primary (and secondary).

Rules (UTS #35 Part 5 §3, the ICU syntax). Applied: `&` resets (with `[before 1]`), the relations
`<` `<<` `<<<` `=` and their `*` star forms with ranges, contractions, extensions (`/`), quoting
and escapes, `[import xx]`, `[normalization on]` and `[optimize …]` (no effect here: input is
always normalized). A locale whose standard rules use anything else (`[reorder]`, `[caseFirst]`,
`[backwards 2]`, `[before 2|3]`, `[first|last …]`, prefixes `|`, `[suppressContractions]`,
`[alternate]`, `[caseLevel]`) is listed in `unsupported`, and `Collator.init` refuses it
rather than sorting it as root.

The placement follows ICU's CollationBuilder: a new item goes right after its reset (before
items an earlier rule put there), a chained item right after the previous one, `[before 1]`
right before the reset at the primary level.
"""

import argparse
import hashlib
import os
import re
import subprocess
import sys
import unicodedata

if unicodedata.unidata_version != "16.0.0":
    sys.exit(f"gen.py needs Python's unicodedata at 16.0.0 (CLDR 46), this one is {unicodedata.unidata_version}")

# CLDR locales ICU 76 ships no collation data for: ICU sorts them as root (aa, bal, ssy, vo are
# not ICU locales at all; for sa and wae ICU orders their own tailored strings as root), and so
# does this module, so that a client agrees with the server's ICU collations.
# tools/interop.zig checks every other tailored locale against the server.
NOT_IN_ICU = {"aa", "bal", "bal_Latn", "sa", "ssy", "vo", "wae"}
SAMPLE = 8  # every SAMPLE-th line of the conformance files goes into src/testdata
COMMON_S = 0x20
COMMON_T = 0x02

# ---------------------------------------------------------------------------------------------
# Root (allkeys_CLDR.txt)


def parse_allkeys(path):
    singles = {}
    contractions = {}
    version = None
    var_primaries = set()
    nonvar_primaries = set()
    for raw in open(path, encoding="utf-8"):
        line = raw.split("#")[0].strip()
        if not line:
            continue
        if line.startswith("@version"):
            version = line.split()[1]
            continue
        if line.startswith("@"):
            sys.exit(f"unexpected directive {line!r}")
        k, v = line.split(";")
        key = tuple(int(x, 16) for x in k.split())
        ces = []
        for star, p, s, t in re.findall(r"\[([.*])([0-9A-F]{4})\.([0-9A-F]{4})\.([0-9A-F]{4})\]", v):
            p, s, t = int(p, 16), int(s, 16), int(t, 16)
            var = star == "*"
            if var:
                var_primaries.add(p)
            elif p:
                nonvar_primaries.add(p)
            ces.append((p, s, t, var))
        assert ces, line
        if len(key) == 1:
            singles[key[0]] = ces
        else:
            contractions[key] = ces
    assert not (var_primaries & nonvar_primaries)
    vmin, vmax = min(var_primaries), max(var_primaries)
    assert all(not (vmin <= p <= vmax) for p in nonvar_primaries), "variable primaries are not one range"
    return version, singles, contractions, (vmin, vmax)


def parse_ranges(path, want):
    out = []
    for raw in open(path, encoding="utf-8"):
        line = raw.split("#")[0].strip()
        if not line:
            continue
        r, v = [x.strip() for x in line.split(";")[:2]]
        if not want(v):
            continue
        a, _, b = r.partition("..")
        out.append((int(a, 16), int(b or a, 16)))
    out.sort()
    merged = []
    for a, b in out:
        if merged and a <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(b, merged[-1][1]))
        else:
            merged.append((a, b))
    return merged


def in_ranges(cp, ranges):
    lo, hi = 0, len(ranges)
    while lo < hi:
        m = (lo + hi) // 2
        if ranges[m][1] < cp:
            lo = m + 1
        elif ranges[m][0] > cp:
            hi = m
        else:
            return True
    return False


class Ucd:
    def __init__(self, d):
        self.unified = parse_ranges(os.path.join(d, "PropList.txt"), lambda v: v == "Unified_Ideograph")
        self.unassigned = parse_ranges(os.path.join(d, "DerivedGeneralCategory.txt"), lambda v: v == "Cn")
        blocks = {}
        for raw in open(os.path.join(d, "Blocks.txt"), encoding="utf-8"):
            line = raw.split("#")[0].strip()
            if not line:
                continue
            r, name = [x.strip() for x in line.split(";")]
            a, b = r.split("..")
            blocks[name] = (int(a, 16), int(b, 16))
        self.blocks = blocks

    def block(self, name):
        return self.blocks[name]


def implicit_ranges(ucd):
    """The UTS #10 §10.1.3 classes as (lo, hi, base, offset) rows; offset None = Han/unassigned
    form (BBBB = cp & 0x7FFF), else BBBB = cp - offset. A code point in no row is 'other'
    (base FBC0, Han form)."""

    def assigned_in(block_names):
        rs = []
        for name in block_names:
            a, b = ucd.block(name)
            cp = a
            while cp <= b:
                if in_ranges(cp, ucd.unassigned):
                    cp += 1
                    continue
                start = cp
                while cp <= b and not in_ranges(cp, ucd.unassigned):
                    cp += 1
                rs.append((start, cp - 1))
        return rs

    rows = []
    for lo, hi in assigned_in(["Tangut", "Tangut Components", "Tangut Supplement"]):
        rows.append((lo, hi, 0xFB00, 0x17000))
    for lo, hi in assigned_in(["Nushu"]):
        rows.append((lo, hi, 0xFB01, 0x1B170))
    for lo, hi in assigned_in(["Khitan Small Script"]):
        rows.append((lo, hi, 0xFB02, 0x18B00))
    core = [ucd.block("CJK Unified Ideographs"), ucd.block("CJK Compatibility Ideographs")]
    for lo, hi in ucd.unified:
        cp = lo
        while cp <= hi:
            is_core = any(a <= cp <= b for a, b in core)
            start = cp
            while cp <= hi and any(a <= cp <= b for a, b in core) == is_core:
                cp += 1
            rows.append((start, cp - 1, 0xFB40 if is_core else 0xFB80, None))
    rows.sort()
    for (a, b, *_), (c, d, *_) in zip(rows, rows[1:]):
        assert b < c
    return rows


def implicit_ces(cp, rows):
    for lo, hi, base, off in rows:
        if lo <= cp <= hi:
            if off is None:
                return [(base + (cp >> 15), COMMON_S, COMMON_T, False), ((cp & 0x7FFF) | 0x8000, 0, 0, False)]
            return [(base, COMMON_S, COMMON_T, False), ((cp - off) | 0x8000, 0, 0, False)]
    return [(0xFBC0 + (cp >> 15), COMMON_S, COMMON_T, False), ((cp & 0x7FFF) | 0x8000, 0, 0, False)]


# ---------------------------------------------------------------------------------------------
# Symbolic weights for tailoring


class Node:
    """A tailored weight: its place in the ordered list `key` (a gap after a root weight)."""

    _n = 0

    def __init__(self, key):
        Node._n += 1
        self.id = Node._n
        self.key = key


def wid(w):
    return ("r", w) if isinstance(w, int) else ("n", w.id)


def base_of(key):
    return key[-1]


class Builder:
    def __init__(self, root):
        self.root = root  # (singles, contractions, implicit rows, sorted root primaries)
        self.overlay = {}
        self.lists = {}

    # -- lookup over root + overlay (UCA main algorithm on NFD input)

    def has(self, key):
        return key in self.overlay or (len(key) > 1 and key in self.root[1]) or (len(key) == 1 and key[0] in self.root[0])

    def get(self, key):
        if key in self.overlay:
            return self.overlay[key]
        if len(key) == 1:
            return self.root[0].get(key[0])
        return self.root[1].get(key)

    def ces_of(self, cps):
        cps = list(cps)
        out = []
        i = 0
        while i < len(cps):
            best = 1
            for n in range(min(len(cps) - i, 8), 1, -1):
                if self.has(tuple(cps[i : i + n])):
                    best = n
                    break
            s = list(cps[i : i + best])
            j = i + best
            # discontiguous: unblocked non-starters after S
            last_ccc = 0
            k = j
            while k < len(cps):
                c = unicodedata.combining(chr(cps[k]))
                if c == 0:
                    break
                if last_ccc == 0 or last_ccc < c:
                    if self.has(tuple(s + [cps[k]])):
                        s.append(cps[k])
                        del cps[k]
                        continue
                last_ccc = c
                k += 1
            got = self.get(tuple(s))
            if got is None:
                assert len(s) == 1
                got = implicit_ces(s[0], self.root[2])
            out.extend(got)
            i = j
        return out

    # -- insertion

    def insert(self, key, after):
        lst = self.lists.setdefault(key, [])
        node = Node(key)
        if after is None:
            lst.insert(0, node)
        else:
            lst.insert(lst.index(after) + 1, node)
        return node

    def append(self, key):
        lst = self.lists.setdefault(key, [])
        node = Node(key)
        lst.append(node)
        return node

    def after(self, level, ce):
        p, s, t, var = ce
        if level == 1:
            if p == 0:
                raise Unsupported("primary relation after an ignorable reset")
            node = p if isinstance(p, Node) else None
            key = p.key if node else ("p", p)
            return (self.insert(key, node), COMMON_S, COMMON_T, var)
        if level == 2:
            if s == 0:
                raise Unsupported("secondary relation after a secondary-ignorable reset")
            node = s if isinstance(s, Node) else None
            key = s.key if node else ("s", wid(p), s)
            return (p, self.insert(key, node), COMMON_T, var)
        node = t if isinstance(t, Node) else None
        key = t.key if node else ("t", wid(p), wid(s), t)
        return (p, s, self.insert(key, node), var)

    def before1(self, ce):
        p, s, t, var = ce
        if isinstance(p, Node):
            lst = self.lists[p.key]
            node = Node(p.key)
            lst.insert(lst.index(p), node)
            return (node, COMMON_S, COMMON_T, var)
        prims = self.root[3]
        import bisect

        k = bisect.bisect_left(prims, p)
        if k == 0:
            raise Unsupported("[before 1] the first primary")
        prev = prims[k - 1]
        return (self.append(("p", prev)), COMMON_S, COMMON_T, var)

    def resolve(self, w, level):
        if isinstance(w, int):
            return (w << 8) | 0x80 if w else 0
        lst = self.lists[w.key]
        i = lst.index(w)
        if i + 1 >= 0x80:
            raise Unsupported("more than 127 tailored weights in one gap")
        return (base_of(w.key) << 8) | (0x80 + 1 + i)


class Unsupported(Exception):
    pass


# ---------------------------------------------------------------------------------------------
# Rule syntax

SYNTAX = set("&<=/|[]'\\#*-")


def tokenize(rules):
    """Yield ('op', text) and ('str', [cps]) tokens; '[...]' as ('opt', text)."""
    i = 0
    n = len(rules)
    toks = []
    while i < n:
        c = rules[i]
        if c.isspace():
            i += 1
            continue
        if c == "#":
            while i < n and rules[i] != "\n":
                i += 1
            continue
        if c == "[":
            depth = 0
            j = i
            while j < n:
                if rules[j] == "[":
                    depth += 1
                elif rules[j] == "]":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            toks.append(("opt", rules[i + 1 : j].strip()))
            i = j + 1
            continue
        if c == "&":
            toks.append(("op", "&"))
            i += 1
            continue
        if c in "<=":
            j = i
            while j < n and rules[j] == c:
                j += 1
            op = rules[i:j]
            if j < n and rules[j] == "*":
                op += "*"
                j += 1
            toks.append(("op", op))
            i = j
            continue
        if c in "/|-":
            toks.append(("op", c))
            i += 1
            continue
        # a string: chars, quoted parts and escapes up to the next syntax char or space
        cps = []
        quoted = False
        while i < n:
            c = rules[i]
            if c == "'":
                if i + 1 < n and rules[i + 1] == "'":
                    cps.append(ord("'"))
                    i += 2
                    continue
                quoted = not quoted
                i += 1
                continue
            if c == "\\":
                # escapes count inside quotes too (ICU unescapes before it parses: '\u0020' is a space)
                if rules[i + 1] == "u":
                    cps.append(int(rules[i + 2 : i + 6], 16))
                    i += 6
                elif rules[i + 1] == "U":
                    cps.append(int(rules[i + 2 : i + 10], 16))
                    i += 10
                elif rules[i + 1] == "x" and rules[i + 2] == "{":
                    j = rules.index("}", i)
                    cps.append(int(rules[i + 3 : j], 16))
                    i = j + 1
                else:
                    cps.append(ord(rules[i + 1]))
                    i += 2
                continue
            if not quoted and (c.isspace() or c in SYNTAX):
                break
            cps.append(ord(c))
            i += 1
        if not cps:
            raise Unsupported(f"syntax at {rules[i:i+20]!r}")
        toks.append(("str", cps))
    return toks


def nfd(cps):
    return tuple(ord(c) for c in unicodedata.normalize("NFD", "".join(map(chr, cps))))


STRENGTH = {"<": 1, "<<": 2, "<<<": 3, "=": 0}


def apply_rules(b, rules, load_rules, depth=0):
    toks = tokenize(rules)
    i = 0
    anchor = None
    before = False

    def take(kind):
        nonlocal i
        if i >= len(toks) or toks[i][0] != kind:
            raise Unsupported(f"expected {kind} at token {i}")
        i += 1
        return toks[i - 1][1]

    while i < len(toks):
        kind, val = toks[i]
        if kind == "opt":
            i += 1
            word = val.split()[0]
            if word in ("normalization", "optimize"):
                continue
            if word == "import":
                if depth > 4:
                    raise Unsupported("import depth")
                apply_rules(b, load_rules(val.split()[1]), load_rules, depth + 1)
                anchor = None
                continue
            raise Unsupported(f"[{val}]")
        if kind == "op" and val == "&":
            i += 1
            before = False
            if i < len(toks) and toks[i][0] == "opt":
                if toks[i][1] != "before 1":
                    raise Unsupported(f"[{toks[i][1]}]")
                before = True
                i += 1
            anchor = b.ces_of(nfd(take("str")))
            continue
        if kind == "op" and val.rstrip("*") in STRENGTH:
            if anchor is None:
                raise Unsupported("relation without a reset")
            i += 1
            level = STRENGTH[val.rstrip("*")]
            if val.endswith("*"):
                items = []
                cps = take("str")
                while i < len(toks) and toks[i] == ("op", "-"):
                    i += 1
                    hi = take("str")
                    lo = cps.pop()
                    items.extend([[c] for c in cps])
                    items.extend([[c] for c in range(lo, hi[0] + 1)])
                    cps = hi[1:]
                items.extend([[c] for c in cps])
                strings = items
                ext = None
            else:
                strings = [take("str")]
                ext = None
                if i < len(toks) and toks[i] == ("op", "|"):
                    raise Unsupported("prefix |")
                if i < len(toks) and toks[i] == ("op", "/"):
                    i += 1
                    ext = take("str")
            for s in strings:
                key = nfd(s)
                if level == 0:
                    ces = list(anchor)
                    b.overlay[key] = ces + (b.ces_of(nfd(ext)) if ext else [])
                    anchor = ces
                    continue
                last = anchor[-1]
                if before:
                    if level != 1:
                        raise Unsupported("[before 1] followed by a weaker relation")
                    new = b.before1(last)
                    before = False
                else:
                    new = b.after(level, last)
                ces = anchor[:-1] + [new]
                b.overlay[key] = ces + (b.ces_of(nfd(ext)) if ext else [])
                anchor = ces
            continue
        raise Unsupported(f"token {toks[i]}")


# ---------------------------------------------------------------------------------------------
# CLDR collation files


def default_type(xml):
    m = re.search(r"<defaultCollation>([^<]+)</defaultCollation>", xml)
    return m.group(1).strip() if m else "standard"


def standard_rules(xml, typ=None):
    """The rules of the locale's default collation (`standard` unless <defaultCollation> says
    otherwise), None when the file has none (the locale sorts as root)."""
    typ = typ or default_type(xml)
    m = re.search(r'<collation type="' + re.escape(typ) + r'"[^>]*>\s*<cr><!\[CDATA\[(.*?)\]\]></cr>', xml, re.S)
    if m is None and typ != "standard":
        raise Unsupported(f"default collation {typ} has no rules here")
    return m.group(1) if m else None


def parent_locales(path):
    """CLDR parentLocales (the general ones and component="collations"), name -> parent."""
    xml = open(path, encoding="utf-8").read()
    out = {}
    for block in re.findall(r"<parentLocales(?: component=\"collations\")?>(.*?)</parentLocales>", xml, re.S):
        for parent, locs in re.findall(r'<parentLocale parent="([^"]+)" locales="([^"]+)"', block):
            for loc in locs.split():
                out[loc] = parent
    return out


def load_locales(cldr):
    d = os.path.join(cldr, "collation")
    out = {}
    for f in sorted(os.listdir(d)):
        if not f.endswith(".xml"):
            continue
        xml = open(os.path.join(d, f), encoding="utf-8").read()
        out[f[:-4]] = xml
    return out


# ---------------------------------------------------------------------------------------------
# Output


def enc_root(ce):
    p, s, t, var = ce
    assert p < 1 << 16 and s < 1 << 9 and t < 1 << 5
    return (p << 15) | (s << 6) | (t << 1) | (1 if var else 0)


def enc64(b, ce):
    p, s, t, _ = ce
    return (b.resolve(p, 1) << 40) | (b.resolve(s, 2) << 16) | b.resolve(t, 3)


def hexrows(vals, width, per):
    """Rows of `per` values; zero as 0, others in hex without padding (the file stays small)."""
    del width
    lines = []
    for k in range(0, len(vals), per):
        lines.append("    " + ", ".join("0" if v == 0 else f"0x{v:X}" for v in vals[k : k + per]) + ",")
    return "\n".join(lines)


def gen_root(version, singles, contractions, var_range, rows, sources):
    pool = []
    pool_index = {}

    def intern(ces):
        enc = tuple(enc_root(c) for c in ces)
        if enc in pool_index:
            return pool_index[enc]
        off = len(pool)
        pool.extend(enc)
        pool_index[enc] = off
        return off

    # contractions first so that entries share pool slices where they can
    contr = []
    first_cps = set()
    for key in sorted(contractions, key=lambda k: (k[0], -len(k), k)):
        ces = contractions[key]
        contr.append((key, intern(ces), len(ces)))
        first_cps.add(key[0])
    missing = first_cps - set(singles)
    assert not missing, f"contraction starts without a single entry: {sorted(missing)[:5]}"

    entries = {}
    for cp, ces in singles.items():
        off = intern(ces)
        assert off < 1 << 16 and len(ces) < 1 << 5
        entries[cp] = (off << 8) | (len(ces) << 1) | (1 if cp in first_cps else 0)
    assert len(pool) < 1 << 16

    blocks = []
    block_index = {}
    stage1 = []
    for hi in range(0x110000 >> 8):
        blk = tuple(entries.get((hi << 8) | lo, 0) for lo in range(256))
        if blk not in block_index:
            block_index[blk] = len(blocks)
            blocks.append(blk)
        stage1.append(block_index[blk])
    stage2 = [v for blk in blocks for v in blk]

    keys = []
    contr_rows = []
    for key, off, n in contr:
        contr_rows.append((len(keys), len(key), off, n))
        keys.extend(key)

    out = []
    out.append("// SPDX-License-Identifier: MIT")
    out.append("// GENERATED by modules/collate/tools/cldr_gen/gen.py (CLDR 46) -- do not hand-edit. Data: Unicode License v3, see NOTICE.")
    for name, digest in sources:
        out.append(f"// {name} sha256 {digest}")
    out.append("")
    out.append("//! The CLDR root collation (allkeys_CLDR.txt) as lookup tables; `root.zig` reads them.")
    out.append("")
    out.append(f'pub const uca_version = "{version}";')
    out.append(f"/// Primaries in [lo, hi] are variable (spaces and punctuation; `alternate = .shifted` ignores them).")
    out.append(f"pub const variable_lo: u16 = 0x{var_range[0]:04X};")
    out.append(f"pub const variable_hi: u16 = 0x{var_range[1]:04X};")
    out.append("")
    out.append("/// Collation elements: p << 15 | s << 6 | t << 1 | variable.")
    out.append(f"pub const ces = [_]u32{{\n{hexrows(pool, 8, 16)}\n}};")
    out.append("")
    out.append("/// Code point >> 8 -> block of 256 entries in `stage2`.")
    out.append(f"pub const stage1 = [_]u8{{\n{hexrows(stage1, 2, 16)}\n}};")
    out.append("")
    out.append("/// 0 = no entry (implicit weights); else ces offset << 8 | count << 1 | starts a contraction.")
    out.append(f"pub const stage2 = [_]u32{{\n{hexrows(stage2, 8, 32)}\n}};")
    assert len(blocks) < 256
    out.append("")
    out.append("/// The code points of every contraction, one after another.")
    out.append(f"pub const contraction_cps = [_]u21{{\n{hexrows(keys, 5, 16)}\n}};")
    out.append("")
    out.append("pub const Contraction = struct { key_off: u16, key_len: u8, ce_off: u16, ce_len: u8 };")
    out.append("/// Sorted by first code point, longer keys first.")
    rows_txt = "\n".join(f"    .{{ .key_off = {a}, .key_len = {b}, .ce_off = {c}, .ce_len = {d} }}," for a, b, c, d in contr_rows)
    out.append(f"pub const contractions = [_]Contraction{{\n{rows_txt}\n}};")
    out.append("")
    out.append("pub const Implicit = struct { lo: u21, hi: u21, base: u16, offset: u21 };")
    out.append("/// UTS #10 §10.1.3: offset 0 = Han form (BBBB = cp & 0x7FFF | 0x8000, AAAA = base + cp >> 15);")
    out.append("/// else BBBB = (cp - offset) | 0x8000, AAAA = base. Any other code point: base 0xFBC0, Han form.")
    irows = "\n".join(f"    .{{ .lo = 0x{lo:X}, .hi = 0x{hi:X}, .base = 0x{base:04X}, .offset = 0x{off or 0:X} }}," for lo, hi, base, off in rows)
    out.append(f"pub const implicit = [_]Implicit{{\n{irows}\n}};")
    out.append("")
    return "\n".join(out)


def gen_tailorings(done, unsupported, parents, sources):
    out = []
    out.append("// SPDX-License-Identifier: MIT")
    out.append("// GENERATED by modules/collate/tools/cldr_gen/gen.py (CLDR 46) -- do not hand-edit. Data: Unicode License v3, see NOTICE.")
    for name, digest in sources:
        out.append(f"// {name} sha256 {digest}")
    out.append("")
    out.append("//! The CLDR \"standard\" tailorings, resolved to weights (see `tools/cldr_gen/gen.py`).")
    out.append("")
    out.append("/// A tailored string (NFD) and its collation elements: p << 40 | s << 16 | t, run-time weights.")
    out.append("pub const Entry = struct { key_off: u16, key_len: u8, ce_off: u16, ce_len: u8 };")
    out.append("pub const Tailoring = struct {")
    out.append("    name: []const u8,")
    out.append("    cps: []const u21,")
    out.append("    /// Sorted by first code point, longer keys first.")
    out.append("    entries: []const Entry,")
    out.append("    ces: []const u64,")
    out.append("};")
    out.append("")
    for name, b, items in done:
        keys = []
        ces = []
        rows = []
        for key, cel in sorted(items, key=lambda kv: (kv[0][0], -len(kv[0]), kv[0])):
            rows.append((len(keys), len(key), len(ces), len(cel)))
            keys.extend(key)
            ces.extend(cel)
        ident = name.replace("-", "_")
        out.append(f"const {ident}_cps = [_]u21{{ {', '.join(f'0x{c:X}' for c in keys)} }};")
        out.append(f"const {ident}_ces = [_]u64{{\n{hexrows(ces, 16, 4)}\n}};")
        rs = " ".join(f".{{ .key_off = {a}, .key_len = {b_}, .ce_off = {c}, .ce_len = {d} }}," for a, b_, c, d in rows)
        out.append(f"const {ident}_entries = [_]Entry{{ {rs} }};")
        out.append("")
    out.append("/// Sorted by name.")
    out.append("pub const all = [_]Tailoring{")
    for name, _, _ in done:
        ident = name.replace("-", "_")
        out.append(f'    .{{ .name = "{name}", .cps = &{ident}_cps, .entries = &{ident}_entries, .ces = &{ident}_ces }},')
    out.append("};")
    out.append("")
    out.append("/// Locales CLDR tailors with rules this module does not apply (the reason after each).")
    out.append("pub const unsupported = [_][]const u8{")
    for name, why in unsupported:
        out.append(f'    "{name}", // {why}')
    out.append("};")
    out.append("")
    out.append("/// CLDR tailors these, but ICU 76 ships no data for them: they sort as root here too.")
    out.append("pub const not_in_icu = [_][]const u8{ " + ", ".join(f'"{n.replace("_", "-")}"' for n in sorted(NOT_IN_ICU)) + " };")
    out.append("")
    out.append("/// CLDR parentLocales that lead to a tailored locale: name, parent.")
    out.append("pub const parents = [_][2][]const u8{")
    for loc, parent in parents:
        out.append(f'    .{{ "{loc}", "{parent}" }},')
    out.append("};")
    out.append("")
    return "\n".join(out)


def zig_fmt(text):
    r = subprocess.run(["zig", "fmt", "--stdin"], input=text.encode(), capture_output=True)
    if r.returncode != 0:
        sys.exit("zig fmt failed:\n" + r.stderr.decode())
    return r.stdout.decode()


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cldr", required=True)
    ap.add_argument("--ucd", required=True)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("-out")
    g.add_argument("-check")
    a = ap.parse_args()

    allkeys = os.path.join(a.cldr, "allkeys_CLDR.txt")
    version, singles, contractions, var_range = parse_allkeys(allkeys)
    ucd = Ucd(a.ucd)
    rows = implicit_ranges(ucd)
    prims = sorted({c[0] for ces in list(singles.values()) + list(contractions.values()) for c in ces if c[0]})
    root = (singles, contractions, rows, prims)
    sources = [("allkeys_CLDR.txt", sha(allkeys))] + [
        (f, sha(os.path.join(a.ucd, f))) for f in ("PropList.txt", "Blocks.txt", "DerivedGeneralCategory.txt")
    ]

    xmls = load_locales(a.cldr)

    def load_rules(name):
        base, _, ext = name.partition("-u-")
        base = base.replace("-", "_")
        typ = None
        if ext:
            m = re.fullmatch(r"co-([a-z0-9-]+)", ext)
            if not m:
                raise Unsupported(f"import of {name}")
            typ = {"phonebk": "phonebook", "trad": "traditional"}.get(m.group(1), m.group(1))
        if base not in xmls:
            raise Unsupported(f"import of {name}")
        r = standard_rules(xmls[base], typ)
        if r is None:
            raise Unsupported(f"import of {name} without rules")
        return r

    done = []
    unsupported = []
    for name in sorted(xmls):
        if name == "root" or name in NOT_IN_ICU:
            continue
        b = Builder(root)
        try:
            rules = standard_rules(xmls[name])
            if rules is None:
                continue
            apply_rules(b, rules, load_rules)
            items = [(k, [enc64(b, ce) for ce in v]) for k, v in b.overlay.items()]
        except Unsupported as e:
            unsupported.append((name.replace("_", "-"), str(e)))
            continue
        done.append((name.replace("_", "-"), b, items))

    known = {n for n, _, _ in done} | {n for n, _ in unsupported}
    parents = []
    for loc, parent in sorted(parent_locales(os.path.join(a.cldr, "supplementalData.xml")).items()):
        loc, parent = loc.replace("_", "-"), parent.replace("_", "-")
        if parent in known and loc not in known:
            parents.append((loc, parent))

    coll_sources = [("collation/" + n + ".xml", sha(os.path.join(a.cldr, "collation", n + ".xml"))) for n in sorted(xmls)]
    files = {
        "root_table.zig": zig_fmt(gen_root(version, singles, contractions, var_range, rows, sources)),
        "tailorings.zig": zig_fmt(gen_tailorings(done, unsupported, parents, [("allkeys_CLDR.txt", sha(allkeys)), ("supplementalData.xml", sha(os.path.join(a.cldr, "supplementalData.xml")))] + coll_sources)),
    }
    for kind in ("NON_IGNORABLE", "SHIFTED"):
        src = os.path.join(a.cldr, f"CollationTest_CLDR_{kind}_SHORT.txt")
        lines = [l.strip() for l in open(src, encoding="utf-8") if l.strip() and not l.startswith("#")]
        keep = [l for l in lines if not any(0xD800 <= int(x, 16) <= 0xDFFF for x in l.split())]
        sample = keep[::SAMPLE]
        head = f"# Every {SAMPLE}th line of CollationTest_CLDR_{kind}_SHORT.txt (CLDR 46, sha256 {sha(src)}),\n"
        head += "# lines with a surrogate code point left out (not UTF-8). Generated by tools/cldr_gen/gen.py.\n"
        files[f"testdata/collation_test_{kind.lower()}.txt"] = head + "\n".join(sample) + "\n"
    if a.out:
        os.makedirs(os.path.join(a.out, "testdata"), exist_ok=True)
        for f, text in files.items():
            open(os.path.join(a.out, f), "w", encoding="utf-8").write(text)
        print(f"wrote {', '.join(files)}: {len(done)} tailorings, {len(unsupported)} unsupported", file=sys.stderr)
    else:
        bad = [f for f, text in files.items() if open(os.path.join(a.check, f), encoding="utf-8").read() != text]
        if bad:
            sys.exit(f"stale: {bad}")
        print("generated files are current", file=sys.stderr)


if __name__ == "__main__":
    main()
