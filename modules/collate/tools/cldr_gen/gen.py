# SPDX-License-Identifier: MIT
"""Generate `src/root_table.zig` (the CLDR root collation: allkeys_CLDR.txt) and
`src/tailorings.zig` (the CLDR "standard" tailorings this module applies, and the variants in
`BUILT_VARIANTS`) from CLDR data.

    tools/cldr_gen/fetch.sh 46                         # into tools/cldr_gen/data/ (gitignored)
    python3 -I tools/cldr_gen/gen.py --cldr tools/cldr_gen/data/46 --ucd tools/cldr_gen/data/ucd16 -out src
    python3 -I tools/cldr_gen/gen.py --cldr tools/cldr_gen/data/46 --ucd tools/cldr_gen/data/ucd16 -check src

Reads allkeys_CLDR.txt, FractionalUCA.txt, collation/*.xml (CLDR release 46), and PropList.txt,
Blocks.txt, DerivedGeneralCategory.txt of UCD 16.0.0 (the implicit weights of UTS #10 §10.1.3).
FractionalUCA.txt is the same root order in ICU's form: its `[top_byte]` lines give the reordering
groups (`[reorder]` moves whole groups, and scripts that share a group move together, as in ICU;
`root_table.zig` carries them as `groups` and `group_codes` for the run time's `-u-kr`) and its
tertiary bytes ICU's case bits (`[caseFirst]`). Rule strings
are normalized with Python's `unicodedata`, which must be Unicode 16.0.0 (Python 3.14), the
version of the data. Needs `zig` on PATH only for `zig fmt --stdin`. The data are Unicode's
(Unicode License v3, see the module's NOTICE); the encoding and this code are ours.

Weights. A root collation element [p.s.t] keeps its integers in `root_table.zig` (p 16 bits, s 9,
t 5, one bit for "variable"). At run time each non-zero weight w becomes (w << 8) | 0x80, which
leaves 127 places after it (and 127 before) for tailored weights: a tailored primary after the
root primary P is (P << 8) | 0x80 + 1 + i, i its place in the gap. Secondary and tertiary
tailorings do the same within the weights of their primary (and secondary).

Rules (UTS #35 Part 5 §3, the ICU syntax). Applied: `&` resets (with `[before 1]`, `[before 2]`,
`[last tertiary ignorable]`, `[last secondary ignorable]` and `[last primary ignorable]`), the relations
`<` `<<` `<<<` `=` and their `*` star forms with ranges, contractions, extensions (`/`), quoting
and escapes, `[import xx]`, `[normalization on]` and `[optimize …]` (no effect here: input is
always normalized), and the settings `[reorder …]` (ICU's makeReorderRanges: scripts, special
groups, `others`), `[caseFirst upper|lower|off]`, `[backwards 2]`, `[alternate shifted|non-ignorable]`
and `[suppressContractions]`, which the run time applies. A locale whose standard rules use
anything else (`[before 3]`, other `[first|last …]`, prefixes `|`, `[caseLevel]`) is listed in
`unsupported`, and `Collator.init` refuses it rather than sorting it as root.

The placement follows ICU's CollationBuilder: a new item goes right after its reset (before
items an earlier rule put there), a chained item right after the previous one, `[before 1]`
right before the reset at the primary level. Case bits of a tailored string follow ICU's
CollationBuilder::setCaseBits: each primary element takes the case of the string's root elements,
the last one "mixed" when the string has more root primaries than tailored ones and their cases
differ; secondary elements are uncased, tertiary ones uppercase.
"""

import argparse
import bisect
import hashlib
import os
import re
import subprocess
import sys
import unicodedata

if unicodedata.unidata_version != "16.0.0":
    sys.exit(f"gen.py needs Python's unicodedata at 16.0.0 (CLDR 46), this one is {unicodedata.unidata_version}")

# CLDR locales ICU 76 ships no collation data for: ICU sorts them as root (aa, bal, ssy, vo are
# not ICU locales at all; for sa and wae ICU orders their own tailored strings as root; ICU
# orders dz, whose CLDR tailoring is draft="unconfirmed", as root too; cu, whose rules set
# [caseLevel on], has no ICU collation data either), and so does this module, so that a client
# agrees with the server's ICU collations. kk_Arab is new in CLDR 46: ICU 76 gives "kk-Arab" the kk
# (Cyrillic) order, and so does this module, which drops the script subtag and finds kk.
# tools/interop.zig checks every other tailored locale against the server.
NOT_IN_ICU = {"aa", "bal", "bal_Latn", "cu", "dz", "kk_Arab", "sa", "ssy", "vo", "wae"}
# Tailorings left out on purpose (refused, with the reason): ko's standard collation orders some
# 4900 Hanja as secondary differences of Hangul syllables (up to 1332 after one syllable, which the
# secondary room above already holds); with it tailorings.zig grows from 125 KB to 1.28 MB, which
# every consumer would carry. Like the CJK collations, it waits for a consumer who needs it.
DEFERRED = {"ko": "Hanja after Hangul: large data, deferred until a consumer needs it"}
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
# Reordering groups and case bits (FractionalUCA.txt)

# ICU's reorder codes of the groups that always stay first (UColReorderCode SPACE..DIGIT)
SPECIAL_GROUPS = {"SPACE": "space", "PUNCTUATION": "punct", "SYMBOL": "symbol", "CURRENCY": "currency", "DIGIT": "digit"}
# the Han group and the group of unassigned code points have no DUCET entries: their implicit
# primaries (UTS #10 §10.1.3), Han up to the unassigned ones, those up to the one of U+10FFFF
HAN_IMPLICIT = (0xFB40, 0xFBC0)
UNASSIGNED_IMPLICIT = (0xFBC0, 0xFBC0 + (0x10FFFF >> 15) + 1)
HAN_SCRIPTS = ("Hani", "Hans", "Hant")
SCRIPT_ALIASES = {"Hira": ("Hrkt",), "Kana": ("Hrkt",)}


class Fractional:
    """The reordering groups of the root order, as ranges of DUCET primaries, and the DUCET
    tertiary weights ICU marks uppercase.

    A group starts at each "first primary" line (FDD1 xxxx) of FractionalUCA.txt: one per script
    and one per special group; lines with the same primary open one group (Hiragana and
    Katakana). An entry belongs to the last group whose first primary is not above its own."""

    def __init__(self, path):
        starts, names = [], []  # fractional first primary and names of each group, in order
        entries = []  # (fractional primary, script code, DUCET primary)
        upper, lower = set(), set()
        for raw in open(path, encoding="utf-8"):
            m = re.match(r"FDD1 [0-9A-F]+;\s*\[([0-9A-F ]+),[^\]]*\]\s*#\s*(.*?) first primary", raw)
            if m:
                first = tuple(int(x, 16) for x in m.group(1).split())
                if starts and starts[-1] == first:
                    names[-1].append(m.group(2))
                else:
                    assert not starts or starts[-1] < first, "first primaries out of order"
                    starts.append(first)
                    names.append([m.group(2)])
                continue
            m = re.match(r"[0-9A-F ]+;\s*((?:\[[^\]]*\])+)\s*#\s*(?:(\w{4})\s)?[^\[]*((?:\[\*?[0-9A-F]{4}\.[0-9A-F]{4}\.[0-9A-F]{4}\])+)", raw)
            if not m:
                continue
            frac = [[x.strip() for x in f.split(",")] for f in re.findall(r"\[([^\]]*)\]", m.group(1))]
            duc = [tuple(int(x, 16) for x in w) for w in re.findall(r"\[\*?([0-9A-F]{4})\.([0-9A-F]{4})\.([0-9A-F]{4})\]", m.group(3))]
            if frac[0][0].startswith("U+"):
                continue  # "same as that character" (radicals): the character itself is listed
            if duc[0][0] and frac[0][0]:
                entries.append((tuple(int(x, 16) for x in frac[0][0].split()), m.group(2), duc[0][0]))
            if len(frac) == len(duc):  # ICU merges some elements; where it does not, one by one
                for f, (p, s, t) in zip(frac, duc):
                    if (p or s) and f[2]:
                        (upper if int(f[2].split()[0], 16) >> 6 == 2 else lower).add(t)
        assert not (upper & lower), f"case is not a function of the tertiary weight: {sorted(upper & lower)}"
        self.upper = upper
        assert names[0] == ["SPACE"] and names[-1] == ["unassigned"] and names[-2] == ["HAN"]
        # the unassigned group moves too (ICU: code points without a script sort above the groups
        # a `[reorder]` lists after `Zzzz`), but has no reorder code: `Zzzz` stands for "the others"
        n = len(starts)
        han, unassigned = n - 2, n - 1
        lo, scripts = {}, [set() for _ in range(n)]
        for first, code, p in entries:
            g = bisect.bisect_right(starts, first) - 1
            if g < 0 or g >= han:
                continue  # before the first group (ignorables) or after the scripts (trailing)
            lo[g] = min(lo.get(g, p), p)
            if code not in (None, "Zyyy", "Zinh", "Zzzz") and names[g][0] not in SPECIAL_GROUPS:
                scripts[g].add(code)
                scripts[g].update(SCRIPT_ALIASES.get(code, ()))
        assert han not in lo and len(lo) == han, "a group without DUCET entries"
        lo[han] = HAN_IMPLICIT[0]
        lo[unassigned] = UNASSIGNED_IMPLICIT[0]
        scripts[han].update(HAN_SCRIPTS)
        for g in range(n):
            if names[g][0] in SPECIAL_GROUPS:
                scripts[g] = {SPECIAL_GROUPS[names[g][0]]}
        self.by_code = {}
        for g in range(n):
            assert scripts[g] or g == unassigned, f"group {names[g]} has no script"
            for code in scripts[g]:
                assert code.lower() not in self.by_code, f"script {code} in two groups"
                self.by_code[code.lower()] = g
        for g in range(1, n):
            assert lo[g - 1] < lo[g], f"groups {names[g - 1]} and {names[g]} out of order in the DUCET primaries"
        self.movable = list(range(n))
        self.start = lo
        self.limit = {g: lo[g + 1] if g + 1 < n else UNASSIGNED_IMPLICIT[1] for g in range(n)}
        self.groups = names
        self.specials = [g for g in range(n) if names[g][0] in SPECIAL_GROUPS]
        assert self.specials == list(range(len(SPECIAL_GROUPS)))

    def reorder(self, codes):
        """ICU's CollationData::makeReorderRanges: the special groups not listed stay first, the
        listed groups follow in the order given, then the others in root order; `others` (Zzzz)
        stands for those, and groups listed after it go last. Returns the moved ranges of DUCET
        primaries as (lo, hi, new lo). The run time's `Reorder.init` does the same for `-u-kr`."""
        low, high, others = [], [], False
        for code in codes:
            if code.lower() in ("others", "zzzz"):
                if others:
                    raise Unsupported("[reorder] lists others twice")
                others = True
                continue
            g = self.by_code.get(code.lower())
            if g is None or g not in self.movable:
                raise Unsupported(f"[reorder {code}]")
            if g in low or g in high:
                raise Unsupported(f"[reorder] lists the group of {code} twice")
            (high if others else low).append(g)
        listed = low + high
        order = [g for g in self.specials if g not in listed] + low
        order += [g for g in self.movable if g not in self.specials and g not in listed] + high
        out = []
        at = self.start[self.movable[0]]
        for g in order:
            lo, hi = self.start[g], self.limit[g] - 1
            if at != lo:
                if out and out[-1][1] + 1 == lo and out[-1][2] - out[-1][0] == at - lo:
                    out[-1] = (out[-1][0], hi, out[-1][2])
                else:
                    out.append((lo, hi, at))
            at += hi - lo + 1
        assert at == self.limit[self.movable[-1]]
        return out

    def group_of(self, primary):
        """The movable group of a DUCET primary, or None."""
        for g in self.movable:
            if self.start[g] <= primary < self.limit[g]:
                return g
        return None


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


LOWER, MIXED, UPPER = 0, 1, 2  # ICU's case bits
# A root weight w is w << SHIFT[level] | the middle of the low bits at run time; tailored weights take
# the places after it (and, for the first primary of a group, before it). Secondary weights get 11
# places of room: Korean puts up to 1332 Hanja secondary after one Hangul syllable.
SHIFT = {1: 8, 2: 12, 3: 8}
TERTIARY_ELEMENT_BASE = 0x20  # above every DUCET tertiary weight (5 bits)
# The tertiary weight of ICU's constructed [last secondary ignorable] element (FractionalUCA.txt
# [,, 3D 02]): no character has it; tertiary elements reset to it sort above those after
# [last tertiary ignorable].
LAST_SECONDARY_IGNORABLE = "last secondary ignorable"


class Builder:
    def __init__(self, root, frac):
        self.root = root  # (singles, contractions, implicit rows, sorted root primaries, highest secondary of an element without a primary)
        self.upper = frac.upper  # DUCET tertiary weights of uppercase elements
        self.group_of = frac.group_of
        self.overlay = {}  # key -> elements (p, s, t, variable, case)
        self.lists = {}
        self.reorder = []  # script codes of [reorder]
        self.case_first = "off"
        self.backwards = False
        self.shifted = False  # [alternate shifted]
        self.suppressed = set()  # first code points of root contractions not used

    # -- lookup over root + overlay (UCA main algorithm on NFD input)

    def has(self, key, root_only=False):
        if not root_only and key in self.overlay:
            return True
        if len(key) > 1 and not root_only and key[0] in self.suppressed:
            return False
        return (len(key) > 1 and key in self.root[1]) or (len(key) == 1 and key[0] in self.root[0])

    def root_ce(self, ce):
        p, s, t, var = ce
        assert p or s or not t, "a tertiary element in the root"
        return (p, s, t, var, UPPER if (p or s) and t in self.upper else LOWER)

    def get(self, key, root_only=False):
        if not root_only and key in self.overlay:
            return self.overlay[key]
        got = self.root[0].get(key[0]) if len(key) == 1 else self.root[1].get(key)
        return None if got is None else [self.root_ce(ce) for ce in got]

    def ces_of(self, cps, root_only=False):
        cps = list(cps)
        out = []
        i = 0
        while i < len(cps):
            best = 1
            for n in range(min(len(cps) - i, 8), 1, -1):
                if self.has(tuple(cps[i : i + n]), root_only):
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
                    if self.has(tuple(s + [cps[k]]), root_only):
                        s.append(cps[k])
                        del cps[k]
                        continue
                last_ccc = c
                k += 1
            got = self.get(tuple(s), root_only)
            if got is None:
                assert len(s) == 1
                got = [self.root_ce(ce) for ce in implicit_ces(s[0], self.root[2])]
            out.extend(got)
            i = j
        return out

    def set_case_bits(self, key, ces):
        """ICU's CollationBuilder::setCaseBits for the elements `ces` of the tailored string `key`
        (NFD, before an extension). The second element of an implicit weight ([BBBB.0000.0000])
        is part of one ICU element, so it counts as no primary of its own."""

        def primary(ce):
            return ce[0] != 0 and (ce[1] != 0 or ce[2] != 0)

        tailored = sum(1 for ce in ces if primary(ce))
        cases = []
        if tailored:
            last = LOWER
            based = 0
            for ce in self.ces_of(key, root_only=True):
                if not primary(ce):
                    continue
                based += 1
                c = ce[4]
                if based < tailored:
                    cases.append(c)
                elif based == tailored:
                    last = c
                elif c != last:
                    last = MIXED
                    break
            if based >= tailored:
                cases.append(last)
        out = []
        for ce in ces:
            p, s, t, var, _ = ce
            if primary(ce):
                c = cases.pop(0) if cases else LOWER
            elif p or s:
                c = LOWER  # a secondary element, or an implicit weight's second half
            else:
                c = UPPER if t else LOWER  # tertiary elements are uppercase
            out.append((p, s, t, var, c))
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
        """A new element right after `ce` at `level` (its case bits are set later)."""
        p, s, t, var, _ = ce
        if level == 1:
            if p == 0:
                raise Unsupported("primary relation after an ignorable reset")
            node = p if isinstance(p, Node) else None
            key = p.key if node else ("p", p)
            return (self.insert(key, node), COMMON_S, COMMON_T, var, LOWER)
        if level == 2:
            if s == 0:
                raise Unsupported("secondary relation after a secondary-ignorable reset")
            node = s if isinstance(s, Node) else None
            key = s.key if node else ("s", wid(p), s)
            return (p, self.insert(key, node), COMMON_T, var, LOWER)
        node = t if isinstance(t, Node) else None
        key = t.key if node else ("t", wid(p), wid(s), t)
        return (p, s, self.insert(key, node), var, LOWER)

    def before1(self, ce):
        p, s, t, var, _ = ce
        if isinstance(p, Node):
            lst = self.lists[p.key]
            node = Node(p.key)
            lst.insert(lst.index(p), node)
            return (node, COMMON_S, COMMON_T, var, LOWER)
        prims = self.root[3]
        import bisect

        k = bisect.bisect_left(prims, p)
        if k == 0:
            raise Unsupported("[before 1] the first primary")
        prev = prims[k - 1]
        if self.group_of(prev) != self.group_of(p):
            # ICU's root has a "first primary" of each script group (U+FDD1 + a letter in
            # FractionalUCA.txt), so the new item stays in the group of `p` and moves with it
            return (self.append(("pb", p)), COMMON_S, COMMON_T, var, LOWER)
        return (self.append(("p", prev)), COMMON_S, COMMON_T, var, LOWER)

    def before2(self, ce):
        """A new element right before `ce` at the secondary level (ICU's CollationBuilder for
        `&[before 2]`): before a tailored secondary weight, in its place; before the common
        secondary weight of a primary, after the items an earlier `[before 2]` put there, below
        the common weight ("BEFORE_WEIGHT16"). The primary stays."""
        p, s, t, var, _ = ce
        if p == 0:
            raise Unsupported("[before 2] on a primary ignorable")
        if isinstance(s, Node):
            lst = self.lists[s.key]
            node = Node(s.key)
            lst.insert(lst.index(s), node)
            return (p, node, COMMON_T, var, LOWER)
        if s != COMMON_S:
            # ICU would go to the root's secondary weight before this one; no CLDR locale needs it
            raise Unsupported("[before 2] on an uncommon root secondary weight")
        return (p, self.append(("sb", wid(p))), COMMON_T, var, LOWER)

    def resolve(self, w, level):
        shift = SHIFT[level]
        mid = 1 << (shift - 1)
        if isinstance(w, int):
            return (w << shift) | mid if w else 0
        if w == LAST_SECONDARY_IGNORABLE:
            raise Unsupported("= [last secondary ignorable]")
        lst = self.lists[w.key]
        i = lst.index(w)
        if w.key[0] == "p" and level == 1 and len(lst) >= mid:
            return (base_of(w.key) << shift) | (mid + 1)  # a long gap: see `continuation`
        if i + 1 >= mid:
            raise Unsupported(f"more than {mid - 1} tailored weights in one gap")
        if w.key[0] == "pb":  # before the first primary of a group, in its own weight
            return (base_of(w.key) << shift) | (mid - len(lst) + i)
        if w.key[0] == "sb":  # before the common secondary weight of a primary ([before 2])
            return (COMMON_S << shift) | (mid - len(lst) + i)
        base = base_of(w.key)
        if w.key[0] == "t" and w.key[1] == w.key[2] == ("r", 0):
            # a tertiary element (no primary, no secondary weight): ICU gives these tertiary
            # weights above all others ("[first secondary ignorable [,, 3D 02]]")
            base = TERTIARY_ELEMENT_BASE + (1 if w.key[3] == LAST_SECONDARY_IGNORABLE else 0)
        return (base << shift) | (mid + 1 + i)

    def continuation(self, p):
        """The second element of a tailored primary in a gap with more tailored primaries than its
        low byte holds (Burmese puts some 300 after one letter), or None. ICU gives such items
        longer primary weights; here every item of the gap gets the same first primary (the gap's
        first place) and a second element [8000+n.0.0] with its place n (1, 2, …) in the gap, as
        an implicit weight's [BBBB.0000.0000] (UTS #10 §10.1.3): it has no secondary or tertiary
        weight, no case, is not variable and is not moved by [reorder], so primaries compare as
        one long weight and the other levels as ICU's single element. (8000+n keeps it clear of
        the merge separator's primary 0001, which `backwards` looks for, and of the variable
        range.) Returns the run-time primary."""
        if not isinstance(p, Node) or p.key[0] != "p":
            return None
        lst = self.lists[p.key]
        if len(lst) < 1 << (SHIFT[1] - 1):
            return None
        n = lst.index(p) + 1
        assert n < 0x8000
        return ((0x8000 + n) << SHIFT[1]) | (1 << (SHIFT[1] - 1))


class Unsupported(Exception):
    pass


# ---------------------------------------------------------------------------------------------
# Rule syntax

SYNTAX = set("&<=/|[]'\\#*-")
# Pattern_White_Space (UAX #31), which ICU's rule parser skips between tokens: the Arabic rules put
# a LEFT-TO-RIGHT MARK (U+200E) before most strings.
PATTERN_WS = set("\t\n\v\f\r \x85\u200e\u200f\u2028\u2029")


def tokenize(rules):
    """Yield ('op', text) and ('str', [cps]) tokens; '[...]' as ('opt', text)."""
    i = 0
    n = len(rules)
    toks = []
    while i < n:
        c = rules[i]
        if c in PATTERN_WS:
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
            if not quoted and (c in PATTERN_WS or c in SYNTAX):
                break
            cps.append(ord(c))
            i += 1
        if not cps:
            raise Unsupported(f"syntax at {rules[i:i+20]!r}")
        toks.append(("str", cps))
    return toks


def unicode_set(text):
    """The code points of a simple UnicodeSet: `[` characters, ranges `a-b` and escapes `]`."""
    if not (text.startswith("[") and text.endswith("]")):
        raise Unsupported(f"UnicodeSet {text}")
    cps = []
    for kind, v in tokenize(text[1:-1].replace("-", " - ")):
        if kind == "op" and v == "-":
            cps.append("-")
        elif kind == "str":
            cps.extend(v)
        else:
            raise Unsupported(f"UnicodeSet {text}")
    out = set()
    k = 0
    while k < len(cps):
        if k + 2 < len(cps) and cps[k + 1] == "-":
            out.update(range(cps[k], cps[k + 2] + 1))
            k += 3
        else:
            assert cps[k] != "-", text
            out.add(cps[k])
            k += 1
    return out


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
            if word == "reorder":
                b.reorder = val.split()[1:]
                continue
            if word == "caseFirst" and val.split()[1:] in (["upper"], ["lower"], ["off"]):
                b.case_first = val.split()[1]
                continue
            if val in ("alternate shifted", "alternate non-ignorable"):
                b.shifted = val == "alternate shifted"
                continue
            if val == "backwards 2":
                b.backwards = True
                continue
            if word == "suppressContractions":
                b.suppressed |= unicode_set(val[len(word) :].strip())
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
            before = 0
            if i < len(toks) and toks[i] == ("opt", "last tertiary ignorable"):
                # ICU: there is no tertiary ignorable but the completely ignorable element
                i += 1
                anchor = [(0, 0, 0, False, LOWER)]
                continue
            if i < len(toks) and toks[i] == ("opt", "last secondary ignorable"):
                # ICU: the root's last secondary ignorable is a constructed tertiary element
                # [,, 3D 02] (FractionalUCA.txt) that no character has; items after it are
                # tertiary elements above those after [last tertiary ignorable]
                i += 1
                anchor = [(0, 0, LAST_SECONDARY_IGNORABLE, False, LOWER)]
                continue
            if i < len(toks) and toks[i] == ("opt", "last primary ignorable"):
                # ICU: the root's last secondary element [, FB 94, 05]; here the highest secondary
                # weight of a root element without a primary, so that items after it (the search
                # collations' Arabic tatweel and Thai phinthu) have a secondary above every other one
                i += 1
                anchor = [(0, b.root[4], COMMON_T, False, LOWER)]
                continue
            if i < len(toks) and toks[i][0] == "opt":
                if toks[i][1] not in ("before 1", "before 2"):
                    raise Unsupported(f"[{toks[i][1]}]")
                before = int(toks[i][1][-1])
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
                if level == 0 and before:
                    raise Unsupported(f"[before {before}] followed by =")
                if level == 0:
                    ces = b.set_case_bits(key, list(anchor))
                    b.overlay[key] = ces + (b.ces_of(nfd(ext)) if ext else [])
                    anchor = ces
                    continue
                last = anchor[-1]
                if before:
                    if level != before:
                        raise Unsupported(f"[before {before}] followed by a relation of another strength")
                    new = b.before1(last) if before == 1 else b.before2(last)
                    before = 0
                else:
                    new = b.after(level, last)
                ces = b.set_case_bits(key, anchor[:-1] + [new])
                b.overlay[key] = ces + (b.ces_of(nfd(ext)) if ext else [])
                anchor = ces
            continue
        raise Unsupported(f"token {toks[i]}")


# ---------------------------------------------------------------------------------------------
# CLDR collation files


def default_type(xml):
    m = re.search(r"<defaultCollation>([^<]+)</defaultCollation>", xml)
    return m.group(1).strip() if m else "standard"


# CLDR collation types and their BCP 47 names (`-u-co-`); a type with a name that is not BCP 47
# (cs "digits-after", draft) is reachable only through ICU's `@collation=` form, which the run time refuses
BCP47_TYPES = {"phonebook": "phonebk", "traditional": "trad", "dictionary": "dict", "search": "search", "eor": "eor", "compat": "compat", "phonetic": "phonetic"}


# The variants built into the tables (the others are refused): each costs data in every binary.
# The owner chose the small ones (2026-12-22, about 5 KB of data together); `search` (19 locales
# and root, about 49 KB), `eor` (root and de, about 25 KB) and bn/kn `trad` (about 42 KB) wait for
# a build option that selects the tailorings linked in.
BUILT_VARIANTS = {
    ("de", "phonebk"), ("de-AT", "phonebk"),
    ("es", "trad"), ("fi", "trad"), ("sv", "trad"), ("vi", "trad"),
    ("ar", "compat"), ("si", "dict"), ("ln", "phonetic"),
}


def variant_types(xml):
    """The collation types of a CLDR file other than its default, with their BCP 47 names."""
    out = []
    for typ in re.findall(r'<collation type="([^"]+)"', xml):
        if typ == default_type(xml) or typ == "standard" or typ.startswith("private-"):
            continue
        if typ in BCP47_TYPES:
            out.append((typ, BCP47_TYPES[typ]))
    return out


def standard_rules(xml, typ=None):
    """The rules of the locale's default collation (`standard` unless <defaultCollation> says
    otherwise), None when the file has none (the locale sorts as root)."""
    typ = typ or default_type(xml)
    m = re.search(r'<collation type="' + re.escape(typ) + r'"[^>]*>\s*(?:<!--.*?-->\s*)*<cr><!\[CDATA\[(.*?)\]\]></cr>', xml, re.S)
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
    """The run-time elements of one symbolic element: one, or two in a long gap (`continuation`)."""
    p, s, t, _, case = ce
    s = b.resolve(s, 2)
    assert s < 1 << 22
    out = [(b.resolve(p, 1) << 40) | (case << 38) | (s << 16) | b.resolve(t, 3)]
    cont = b.continuation(p)
    if cont is not None:
        out.append(cont << 40)
    return out


def hexrows(vals, width, per):
    """Rows of `per` values; zero as 0, others in hex without padding (the file stays small)."""
    del width
    lines = []
    for k in range(0, len(vals), per):
        lines.append("    " + ", ".join("0" if v == 0 else f"0x{v:X}" for v in vals[k : k + per]) + ",")
    return "\n".join(lines)


def gen_root(version, singles, contractions, var_range, rows, frac, sources):
    upper = frac.upper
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
    out.append("/// Bit t is set when ICU marks an element of tertiary weight t (with a primary or a secondary")
    out.append("/// weight) uppercase: its case bits, which `caseFirst` orders by (FractionalUCA.txt).")
    out.append(f"pub const upper_tertiaries: u32 = 0x{sum(1 << t for t in upper):08X};")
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
    # the reordering groups, for `-u-kr` / `Options.reorder` and `maxVariable` at run time
    assert frac.start[0] == var_range[0] and frac.limit[1] - 1 == var_range[1], "space and punctuation are not the variable range"
    out.append("/// The reordering groups of the root order (FractionalUCA.txt), in root order: DUCET primaries lo..hi.")
    out.append("/// The first five are the special groups space, punct, symbol, currency and digit (`maxVariable`")
    out.append("/// takes the first four); then one group per script or per scripts that share one (Hiragana and")
    out.append("/// Katakana); Han (its implicit primaries) last.")
    out.append("pub const Group = struct { lo: u16, hi: u16 };")
    grows = "\n".join(f"    .{{ .lo = 0x{frac.start[g]:04X}, .hi = 0x{frac.limit[g] - 1:04X} }}, // {' '.join(frac.groups[g])}" for g in frac.movable)
    out.append(f"pub const groups = [_]Group{{\n{grows}\n}};")
    out.append("/// The reorder codes (ISO 15924 script codes and the special groups, lowercase) and the index of")
    out.append("/// their group in `groups`, sorted by code.")
    out.append("pub const GroupCode = struct { code: []const u8, group: u8 };")
    crows = "\n".join(f'    .{{ .code = "{code}", .group = {g} }},' for code, g in sorted(frac.by_code.items()))
    assert len(frac.movable) < 256
    out.append(f"pub const group_codes = [_]GroupCode{{\n{crows}\n}};")
    out.append("")
    out.append("pub const Implicit = struct { lo: u21, hi: u21, base: u16, offset: u21 };")
    out.append("/// UTS #10 §10.1.3: offset 0 = Han form (BBBB = cp & 0x7FFF | 0x8000, AAAA = base + cp >> 15);")
    out.append("/// else BBBB = (cp - offset) | 0x8000, AAAA = base. Any other code point: base 0xFBC0, Han form.")
    irows = "\n".join(f"    .{{ .lo = 0x{lo:X}, .hi = 0x{hi:X}, .base = 0x{base:04X}, .offset = 0x{off or 0:X} }}," for lo, hi, base, off in rows)
    out.append(f"pub const implicit = [_]Implicit{{\n{irows}\n}};")
    out.append("")
    return "\n".join(out)


def gen_tailorings(done, variants, unbuilt, unsupported, parents, sources):
    out = []
    out.append("// SPDX-License-Identifier: MIT")
    out.append("// GENERATED by modules/collate/tools/cldr_gen/gen.py (CLDR 46) -- do not hand-edit. Data: Unicode License v3, see NOTICE.")
    for name, digest in sources:
        out.append(f"// {name} sha256 {digest}")
    out.append("")
    out.append("//! The CLDR \"standard\" tailorings, resolved to weights (see `tools/cldr_gen/gen.py`).")
    out.append("")
    out.append("/// A tailored string (NFD) and its collation elements: p << 40 | case << 38 | s << 16 | t, run-time")
    out.append("/// weights; case is ICU's case bits (0 lower, 1 mixed, 2 upper).")
    out.append("pub const Entry = struct { key_off: u16, key_len: u8, ce_off: u16, ce_len: u8 };")
    out.append("/// Root primaries (16 bits) lo..hi move to to..to + hi - lo: a reordering group or several.")
    out.append("pub const Reorder = struct { lo: u16, hi: u16, to: u16 };")
    out.append("/// Which case sorts first at the tertiary level (ICU `UCOL_CASE_FIRST`).")
    out.append("pub const CaseFirst = enum {")
    out.append("    /// By the tertiary weights alone (ICU's default): \"a\" < \"A\", but case is one difference among others.")
    out.append("    off,")
    out.append("    /// Lowercase before mixed case before uppercase, ahead of the other tertiary differences.")
    out.append("    lower,")
    out.append("    /// Uppercase before mixed case before lowercase, ahead of the other tertiary differences.")
    out.append("    upper,")
    out.append("};")
    out.append("pub const Tailoring = struct {")
    out.append("    name: []const u8,")
    out.append("    cps: []const u21,")
    out.append("    /// Sorted by first code point, longer keys first.")
    out.append("    entries: []const Entry,")
    out.append("    ces: []const u64,")
    out.append("    /// `[reorder …]`: the moved ranges, by `lo`.")
    out.append("    reorder: []const Reorder = &.{},")
    out.append("    /// `[caseFirst …]`.")
    out.append("    case_first: CaseFirst = .off,")
    out.append("    /// `[backwards 2]`: secondary weights compare from the end (French accents).")
    out.append("    backwards: bool = false,")
    out.append("    /// `[alternate shifted]`: variable elements are ignorable unless the caller says otherwise (Thai).")
    out.append("    shifted: bool = false,")
    out.append("    /// `[suppressContractions …]`: root contractions that start with these are not used.")
    out.append("    suppressed: []const u21 = &.{},")
    out.append("    /// The collation type (`-u-co-`; BCP 47 name) of a table in `variants`.")
    out.append("    co: []const u8 = \"standard\",")
    out.append("};")
    out.append("")
    tables = [(name, name.replace("-", "_"), b, items) for name, b, items in done]
    tables += [(loc, f"{loc}_{bcp}".replace("-", "_"), b, items) for loc, bcp, b, items in variants]
    for name, ident, b, items in tables:
        keys = []
        ces = []
        rows = []
        for key, cel in sorted(items, key=lambda kv: (kv[0][0], -len(kv[0]), kv[0])):
            rows.append((len(keys), len(key), len(ces), len(cel)))
            keys.extend(key)
            ces.extend(cel)
        out.append(f"const {ident}_cps = [_]u21{{ {', '.join(f'0x{c:X}' for c in keys)} }};")
        out.append(f"const {ident}_ces = [_]u64{{\n{hexrows(ces, 16, 4)}\n}};")
        rs = " ".join(f".{{ .key_off = {a}, .key_len = {b_}, .ce_off = {c}, .ce_len = {d} }}," for a, b_, c, d in rows)
        out.append(f"const {ident}_entries = [_]Entry{{ {rs} }};")
        if b.reorder:
            moves = " ".join(f".{{ .lo = 0x{lo:04X}, .hi = 0x{hi:04X}, .to = 0x{to:04X} }}," for lo, hi, to in b.moves)
            out.append(f"/// [reorder {' '.join(b.reorder)}]")
            out.append(f"const {ident}_reorder = [_]Reorder{{ {moves} }};")
        out.append("")
    def row(name, ident, b, co):
        extra = ""
        if b.reorder:
            extra += f", .reorder = &{ident}_reorder"
        if b.case_first != "off":
            extra += f", .case_first = .{b.case_first}"
        if b.backwards:
            extra += ", .backwards = true"
        if b.shifted:
            extra += ", .shifted = true"
        if b.suppressed:
            extra += ", .suppressed = &.{ " + ", ".join(f"0x{c:X}" for c in sorted(b.suppressed)) + " }"
        if co != "standard":
            extra += f', .co = "{co}"'
        out.append(f'    .{{ .name = "{name}", .cps = &{ident}_cps, .entries = &{ident}_entries, .ces = &{ident}_ces{extra} }},')

    out.append("/// The default collation of each locale, sorted by name.")
    out.append("pub const all = [_]Tailoring{")
    for name, b, _ in done:
        row(name, name.replace("-", "_"), b, "standard")
    out.append("};")
    out.append("")
    out.append("/// The other collation types (`-u-co-`) of the locales and of the root, sorted by name and type.")
    out.append("pub const variants = [_]Tailoring{")
    for loc, bcp, b, _ in variants:
        row(loc, f"{loc}_{bcp}".replace("-", "_"), b, bcp)
    out.append("};")
    out.append("")
    out.append("/// The other collation types CLDR has for a locale (or the root) whose standard order is applied,")
    out.append("/// but which are not built (`-u-co-` refuses them): name, type.")
    out.append("pub const unbuilt_variants = [_][2][]const u8{")
    for loc, bcp in unbuilt:
        out.append(f'    .{{ "{loc}", "{bcp}" }},')
    out.append("};")
    out.append("")
    out.append("/// The collation types `-u-co-` may name: `standard` and the BCP 47 names of CLDR's other types.")
    out.append("pub const collation_types = [_][]const u8{ " + ", ".join(f'"{t}"' for t in sorted(set(BCP47_TYPES.values()) | {"standard"})) + " };")
    out.append("")
    out.append("/// Locales CLDR tailors with rules this module does not apply (the reason after each).")
    out.append("pub const unsupported = [_][]const u8{")
    for name, why in unsupported:
        out.append(f'    "{name}", // {why}')
    out.append("};")
    out.append("")
    out.append("/// CLDR tailors these, but ICU 76 does not apply the tailoring: they sort as root here too (kk-Arab as kk).")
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
    max_s0 = max(c[1] for ces in list(singles.values()) + list(contractions.values()) for c in ces if not c[0])
    root = (singles, contractions, rows, prims, max_s0)
    fractional = os.path.join(a.cldr, "FractionalUCA.txt")
    frac = Fractional(fractional)
    sources = [("allkeys_CLDR.txt", sha(allkeys)), ("FractionalUCA.txt", sha(fractional))] + [
        (f, sha(os.path.join(a.ucd, f))) for f in ("PropList.txt", "Blocks.txt", "DerivedGeneralCategory.txt")
    ]

    xmls = load_locales(a.cldr)

    def load_rules(name):
        base, _, ext = name.partition("-u-")
        base = base.replace("-", "_")
        if base == "und":
            base = "root"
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
        b = Builder(root, frac)
        try:
            if name in DEFERRED:
                raise Unsupported(DEFERRED[name])
            rules = standard_rules(xmls[name])
            if rules is None:
                continue
            apply_rules(b, rules, load_rules)
            b.moves = frac.reorder(b.reorder) if b.reorder else []
            items = [(k, [w for ce in v for w in enc64(b, ce)]) for k, v in b.overlay.items()]
            assert all(len(v) <= 40 for _, v in items), f"{name}: an expansion longer than Iter.ces"
        except Unsupported as e:
            unsupported.append((name.replace("_", "-"), str(e)))
            continue
        done.append((name.replace("_", "-"), b, items))

    # the other collation types (`-u-co-`) of the locales built above, and the root's
    refused = {n for n, _ in unsupported}
    variants, unbuilt = [], []
    for name in sorted(xmls):
        loc = name.replace("_", "-")
        if name in NOT_IN_ICU or loc in refused:
            continue  # ICU has no data for the locale, or its standard order is refused
        for typ, bcp in variant_types(xmls[name]):
            if (loc, bcp) not in BUILT_VARIANTS:
                unbuilt.append((loc, bcp))
                continue
            b = Builder(root, frac)
            try:
                apply_rules(b, standard_rules(xmls[name], typ), load_rules)
                b.moves = frac.reorder(b.reorder) if b.reorder else []
                items = [(k, [w for ce in v for w in enc64(b, ce)]) for k, v in b.overlay.items()]
                assert all(len(v) <= 40 for _, v in items), f"{name} {typ}: an expansion longer than Iter.ces"
            except Unsupported as e:
                sys.exit(f"{name} {typ}: {e}")
            variants.append((loc, bcp, b, items))

    assert {(loc, bcp) for loc, bcp, _, _ in variants} == BUILT_VARIANTS, "a built variant CLDR does not have"
    known = {n for n, _, _ in done} | {n for n, _ in unsupported} | {loc for loc, _, _, _ in variants} | {loc for loc, _ in unbuilt}
    parents = []
    for loc, parent in sorted(parent_locales(os.path.join(a.cldr, "supplementalData.xml")).items()):
        loc, parent = loc.replace("_", "-"), parent.replace("_", "-")
        if parent in known and loc not in known:
            parents.append((loc, parent))

    coll_sources = [("collation/" + n + ".xml", sha(os.path.join(a.cldr, "collation", n + ".xml"))) for n in sorted(xmls)]
    files = {
        "root_table.zig": zig_fmt(gen_root(version, singles, contractions, var_range, rows, frac, sources)),
        "tailorings.zig": zig_fmt(gen_tailorings(done, variants, unbuilt, unsupported, parents, [("allkeys_CLDR.txt", sha(allkeys)), ("FractionalUCA.txt", sha(fractional)), ("supplementalData.xml", sha(os.path.join(a.cldr, "supplementalData.xml")))] + coll_sources)),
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
