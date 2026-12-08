#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""check-secret-api — the static half of the dead-stack rule.

WHY THIS EXISTS
---------------
Ten dead-stack waves (2026-10-08..09) found the
same three shapes in every secret-holding module, each time with a
hand-written stack probe and three ReleaseFast builds per module:

  1. a secret passed BY VALUE (`sk: SecretKey`, `seed: [32]u8`): the caller's
     frame keeps a copy the callee can never wipe;
  2. a secret RETURNED by value (`!KeyPair`, `SharedSecret`): the result slot
     and the error-union temporary in the caller hold it;
  3. a public entry point that touches a secret with no dead-stack burn: the
     body's frames (and std's frames under it) keep every intermediate.

All three are visible in the SOURCE of a public signature, so this gate finds
them in seconds over the whole collection, with no build. The stack probes
stay the dynamic half: they prove a burn is deep enough, which no source scan
can. This gate proves the burn and the pointer shapes are THERE.

The convention it enforces (owner decision 2026-10-08, CONVENTIONS.md §2.1.1):
secret inputs by `*const T`, secret results through an `out: *T` parameter,
every public entry point that touches a secret runs its body under a burn
(`burn.run`/`burn.stack`, or a module's own `burn*` helper).

WHAT COUNTS AS A SECRET
-----------------------
A parameter or result whose TYPE name says so (`SecretKey`, `PrivateKey`,
`KeyPair`, `SigningKey`, `*Secret*`, `Seed`), or a byte array (`[N]u8`) whose
PARAMETER name says so (`seed`, `sk`, `*secret*`, `password`, `psk`, `ikm`,
`prk`, `priv*`, `ephemeral*`, `nonce_k`, ...), or a byte array returned by a
function whose NAME says so (`deriveSecret`, `sessionKey`, ...; never one with
`public` in it). This is a name heuristic and it is meant to be one: the names
are the module's own statement of what the value is. A secret with an
innocent name is invisible here -- the stack probe is what covers that.

WHAT COUNTS AS PUBLIC
---------------------
`pub` in Zig is per FILE; the module's API is what `src/root.zig` exports.
A file imported whole (`pub const x = @import("x.zig")`) from root or from
another public file is public in full; a name re-exported from a file
(`pub const Name = x.Name`) makes that declaration -- a function, or a type
and every `pub fn` inside it -- public. Everything else is internal and runs
under some public entry point's burn.

ACCEPTED SHAPES
---------------
  * A std-shaped by-value surface kept for compatibility is fine when a safe
    twin exists in the module: `fromSecretKey` beside `fromSecretKeyInto`
    (suffix `Into`). The twin is what direct callers are pointed to.
  * Wipes (`deinit`, `wipe`, `zeroize`, `clear`, `destroy`) and trivial
    bodies (no call other than builtins) need no burn.
  * Per-arm burns (kind `noburn-arm`, 2026-12-08): when a body's burn comes
    only from SOME arms of a `switch` (dnssec `signRrset`), every arm that
    does work must burn too. An arm that touches no secret (a protocol
    dispatcher's data path) is exempted for the whole function by
        // burn-arms-ok: <reason>
    in the comment block above the `pub fn` (only this kind; byval/ret/noburn
    still apply).
  * Anything else is exempted only by a marker in the doc/comment lines
    directly above the `pub fn`:
        // secret-api-ok: <reason>
    with a non-empty reason (same rule as `global-alloc-ok:`).

BURN FRAMES (kind `burnframe`, CONVENTIONS.md §2.1.1 D4, 2026-11-27)
---------------------------------------------------------------------
In EVERY function of a module (public or not): one that burns with a
`defer` in its own body must run its work through `noinline fn`s or
`@call(.never_inline, ...)` -- an inlined callee leaves its intermediates in
the burning frame, above the burned region, and whether LLVM inlines depends
on the consumer's call sites. See `burn_frame_findings`. Exempted per call by
`// burn-frame-ok: <reason>` on the call's line or directly above it.

MODES
-----
  check-secret-api.py                    report every finding, exit 1 if any
  check-secret-api.py --ratchet          fail only on findings not in the
                                         baseline, and on baseline rows that
                                         no longer fire (delete them)
  check-secret-api.py --update-baseline  rewrite secret-api-baseline.txt
  check-secret-api.py --prune [--modules=a,b]
                                         delete baseline rows that no longer
                                         fire (never adds one)
  --modules=a,b                          scan only these modules
  --summary                              one line per module
"""

import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BASELINE = os.path.join(REPO, "scripts", "checks", "secret-api-baseline.txt")

# Files that are never the published module.
SKIP_FILE = re.compile(r"(_test|_vectors|^bench|^ctgrind_harness|^test_shim|^fuzz\w*|^testkit\w*)\.zig$")

SECRET_TYPE = re.compile(
    r"^(SecretKey|PrivateKey|KeyPair|Keypair|SigningKey|Seed|SharedSecret"
    r"|\w*Secret|\w*Secrets|Secret\w*|\w+SecretKey|\w+PrivateKey|\w+KeyPair|\w+SigningKey)$"
)
SECRET_NAME = re.compile(
    r"^(seed|\w+_seed|seed_\w+|sk|\w+_sk|sk_\w+|\w*secret\w*|priv|priv_\w+|\w+_priv|privkey|private_key"
    r"|\w+_private_key|password|passphrase|psk|ikm|prk|nonce_k|msk|master_key|ephemeral\w*"
    r"|key_pair|keypair|kp|shared_key|session_key|traffic_key|static_key|identity_key)$"
)
# In a module of the `crypto` lib (build.zig's module table) a bare `key` is a
# symmetric secret; elsewhere it is far more often a map key.
CRYPTO_NAME = re.compile(r"^(key|\w+_key|key_\w+|k|mac_key|enc_key|kek|cek|dek)$")
NOT_SECRET_NAME = re.compile(r"(?i)(public|pub_|_pub|pk$|^pk_|peer|remote|their|verif|id$|_len$|length)")
# Byte-array RESULTS: the function name is the only statement of what they are.
SECRET_RET_FN = re.compile(r"(?i)(secret|seed|private|priv[A-Z_]|sharedkey|sessionkey|traffickey|derive\w*key)")
PUBLIC_FN = re.compile(r"(?i)public")
# Type names the SECRET_TYPE pattern catches but that hold no secret.
NOT_SECRET_TYPE_SRC = (r"^(Encrypted\w*|Public\w*|\w*Public\w*|\w*(Len|Length|Size|Error|Tag|Kind|Id|Label|Options)|SecretSharing)$")
NOT_SECRET_TYPE = re.compile(NOT_SECRET_TYPE_SRC)
# Read-only accessors of a secret-holding object: they return public facts
# (its public key, a length, a counter) and touch no secret.
ACCESSOR = re.compile(r"^(public\w*|\w*[Ll]en|\w*[Ll]ength|position|remaining|levelList|count|size|id|keyId|algorithm\w*)$")

WIPE_FNS = {"deinit", "wipe", "zeroize", "clear", "destroy", "secureZero"}
MARKER = re.compile(r"secret-api-ok:\s*(\S.*)?$")
ARMS_MARKER = re.compile(r"burn-arms-ok:\s*(\S.*)?$")


def strip_comments(src):
    """Blank `//` comments (keeping offsets and line numbers intact)."""
    out = []
    for line in src.split("\n"):
        in_str = esc = False
        cut = len(line)
        for i, c in enumerate(line):
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = not in_str
            elif c == "/" and not in_str and line[i : i + 2] == "//":
                cut = i
                break
        out.append(line[:cut] + " " * (len(line) - cut))
    return "\n".join(out)


def match_close(s, i):
    """s[i] is `(`, `[` or `{`; index just after its partner."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = []
    in_str = False
    n = len(s)
    while i < n:
        c = s[i]
        if in_str:
            if c == "\\":
                i += 1
            elif c == '"' or c == "\n":
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "'" and i + 2 < n:
            # char literal: skip it whole (`'{'`, `'\''`)
            j = s.find("'", i + 2 if s[i + 1] == "\\" else i + 1)
            if j != -1 and j - i <= 12:
                i = j
        elif c in pairs:
            stack.append(pairs[c])
        elif c in ")]}":
            if stack:
                stack.pop()
            if not stack:
                return i + 1
        i += 1
    return n


def split_top(s):
    parts, d, cur = [], 0, []
    for c in s:
        if c in "([{":
            d += 1
        elif c in ")]}":
            d -= 1
        if c == "," and d == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
    if "".join(cur).strip():
        parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


PUBFN = re.compile(r"\bpub\s+(?:inline\s+|noinline\s+|export\s+)?fn\s+(\w+)\s*\(")
ANYFN = re.compile(r"(?<![\w.])((?:pub\s+)?(?:inline\s+|noinline\s+|export\s+)?)fn\s+(\w+)\s*\(")
CONTAINER = re.compile(
    r"\bconst\s+(\w+)\s*(?::\s*type\s*)?=\s*(?:extern\s+|packed\s+)?(?:struct|union|opaque)\b[^{;]*\{"
)
TYPE_FN = re.compile(r"\bfn\s+(\w+)\s*\(")
IMPORT_WHOLE = re.compile(r"\bpub\s+const\s+(\w+)\s*=\s*@import\(\s*\"([^\"]+\.zig)\"\s*\)")
IMPORT_ANY = re.compile(r"\bconst\s+(\w+)\s*=\s*@import\(\s*\"([^\"]+\.zig)\"\s*\)")
REEXPORT = re.compile(r"\bpub\s+const\s+(\w+)\s*=\s*(\w+)\.([\w.]+)\s*;")


class FileInfo:
    def __init__(self, path, raw):
        self.path = path
        self.raw_lines = raw.split("\n")
        self.src = strip_comments(raw)
        self.containers = []  # (start, end, name)
        for m in CONTAINER.finditer(self.src):
            ob = m.end() - 1
            self.containers.append((ob, match_close(self.src, ob), m.group(1)))
        # `fn Name(...) type { return struct {...} }` -- a generic type.
        for m in TYPE_FN.finditer(self.src):
            pe = match_close(self.src, m.end() - 1)
            rest = self.src[pe : pe + 40]
            mm = re.match(r"\s*type\s*\{", rest)
            if mm:
                ob = pe + mm.end() - 1
                self.containers.append((ob, match_close(self.src, ob), m.group(1)))
        self.containers.sort()

    def fields(self, start, end):
        """(name, type) of the fields directly inside the container body."""
        src = self.src
        parts, cur, depth = [], [], 0
        i = start + 1
        while i < end - 1:
            c = src[i]
            if c == "{" and depth == 0:
                i = match_close(src, i)  # a fn body or a nested container
                cur.append(" ")
                continue
            if c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            if depth == 0 and c in ",;":
                parts.append("".join(cur))
                cur = []
            else:
                cur.append(c)
            i += 1
        parts.append("".join(cur))
        out = []
        for part in parts:
            m = re.match(r"^\s*(\w+)\s*:\s*(.+?)\s*(=.*)?$", " ".join(part.split()))
            if m and m.group(1) not in ("const", "var", "fn", "pub", "test", "comptime"):
                out.append((m.group(1), m.group(2)))
        return out

    def enclosing(self, pos):
        """Innermost-first list of container names around `pos`."""
        names = [(s, n) for s, e, n in self.containers if s < pos < e]
        names.sort(reverse=True)
        return [n for _, n in names]

    def line_of(self, pos):
        return self.src.count("\n", 0, pos) + 1

    def marker_above(self, line, marker=None):
        """`secret-api-ok:` (or `marker`) in the comment block directly above line `line`."""
        marker = marker or MARKER
        i = line - 2
        while i >= 0:
            t = self.raw_lines[i].strip()
            if not t.startswith("//"):
                return None
            m = marker.search(t)
            if m:
                return m.group(1) or ""
            i -= 1
        return None


def all_fns(fi):
    """(name, params, ret, body, pos, is_pub) for every fn with a body."""
    src = fi.src
    for m in ANYFN.finditer(src):
        is_pub = m.group(1).strip().startswith("pub")
        name = m.group(2)
        po = m.end() - 1
        pe = match_close(src, po)
        params = split_top(src[po + 1 : pe - 1])
        j = pe
        n = len(src)
        while j < n:
            c = src[j]
            if c == "{":
                head = src[pe:j]
                if re.search(r"(error|struct|union|enum)\s*(\([^)]*\))?\s*$", head):
                    j = match_close(src, j)
                    continue
                break
            if c == ";":
                break
            j += 1
        ret = " ".join(src[pe:j].split())
        body = ""
        if j < n and src[j] == "{":
            body = src[j : match_close(src, j)]
        yield name, params, ret, body, m.start(), is_pub


def norm_type(t):
    t = " ".join(t.split())
    return re.sub(r"^(comptime|noalias)\s+", "", t)


def is_pointer(t):
    return bool(re.match(r"^\?*\s*(\*|\[\]|\[\*|\[:)", t))


def pointee(t):
    return re.sub(r"^\?*\s*\*\s*(align\([^)]*\)\s*)?(const\s+)?(volatile\s+)?", "", t)


def type_name(t):
    t = t.lstrip("?").strip()
    m = re.match(r"^(?:[\w.]*\.)?(\w+)$", t)
    return m.group(1) if m else None


def is_byte_array(t):
    return bool(re.match(r"^\?*\s*\[[^\]]+\]\s*u8$", t))


def resolve_self(tn, fi, pos):
    if tn in ("Self", "@This()") or tn is None:
        enc = fi.enclosing(pos)
        return enc[0] if enc else tn
    return tn


def is_byte_slice(t):
    return bool(re.match(r"^\?*\s*\[\](const\s+)?u8$", t))


def secret_name(pname, crypto):
    if NOT_SECRET_NAME.search(pname):
        return False
    return bool(SECRET_NAME.match(pname) or (crypto and CRYPTO_NAME.match(pname)))


SECRET_FIELDS = {}  # derived type -> the fields that make it secret
ALL_INDIRECT = set()  # module containers whose every field is a slice/pointer
DERIVED = set()  # secret held inline
DERIVED_REF = set()  # secret referenced (slice/pointer/list)


def derive_secret_types(files, crypto=False):
    """Containers holding a secret field are secret types themselves (fixpoint).

    Fields count by their TYPE or by an explicit secret NAME (`secret*`,
    `seed`, `sk`, `priv*`, ...) -- never by the crypto-lib `key` names, which
    in a struct are as often public keys (`init_key`, `encryption_key`).
    Returns (inline, referencing): `inline` types hold a secret in their own
    bytes, so a by-value copy copies it; `referencing` ones (a slice, a
    pointer, an ArrayList of secret bytes) do not, but their methods still
    touch the secret and need a burn."""
    conts = []
    for fi in files.values():
        for st, en, name in fi.containers:
            conts.append((name, fi.fields(st, en)))
    # A type NAMED like a secret whose fields are all slices/pointers
    # (mls `GroupSecrets`: three slices into caller memory) copies only
    # pointers when passed by value: it touches a secret, it is not one.
    ALL_INDIRECT.clear()
    for name, flds in conts:
        if flds and all(re.match(r"^\?*\s*(\*|\[\]|\[\*)", t) for _, t in flds):
            ALL_INDIRECT.add(name)
    inline, ref = set(), set()
    SECRET_FIELDS.clear()
    grew = True
    while grew:
        grew = False
        for name, flds in conts:
            if NOT_SECRET_TYPE.match(name):
                continue
            for fname, ftype in flds:
                indirect = bool(re.search(r"[*]|\[\]|ArrayList|HashMap|\[\*", ftype))
                tns = set(re.findall(r"\b([A-Z]\w*)\b", ftype))
                # A `std.`-qualified type is std's, never this module's
                # namesake: pg's `largeobject.Writer` made every
                # `*std.Io.Writer` field and parameter a secret holder
                # (2026-12-08: ~40 false pg findings).
                local = set(re.findall(r"(?<![\w.])([A-Z]\w*)\b", re.sub(r"\bstd(?:\.\w+)+", "", ftype)))
                by_type_inline = any((SECRET_TYPE.match(t) and not NOT_SECRET_TYPE.match(t)) for t in tns) or any(t in inline for t in local)
                by_type_ref = any(t in ref for t in local)
                by_name = (bool(SECRET_NAME.match(fname)) or (crypto and fname in ("key", "keys"))) and not NOT_SECRET_NAME.search(fname) and "u8" in ftype
                if by_type_inline or by_type_ref or by_name:
                    SECRET_FIELDS.setdefault(name, set()).add(fname)
                if (by_type_inline or by_name) and not indirect and name not in inline:
                    inline.add(name)
                    ref.add(name)
                    grew = True
                elif (by_type_inline or by_type_ref or by_name) and name not in ref:
                    ref.add(name)
                    grew = True
    # Aliases (`const Share = Dpf.Key;`, `pub const Seed = [16]u8;` excluded —
    # only a NAMED type on the right): an alias of a secret type is one.
    # Found by the C4 sweep: pir's `Share` slipped past by name (2026-10-09).
    alias_re = re.compile(r"\bconst\s+([A-Z]\w*)\s*=\s*(?:[\w]+\.)*([A-Z]\w*)\s*;")
    aliases = [(m.group(1), m.group(2)) for fi in files.values() for m in alias_re.finditer(fi.src)]
    grew = True
    while grew:
        grew = False
        for a, t in aliases:
            if a == t:  # a re-export under the same name: same type
                continue
            secret_t = (SECRET_TYPE.match(t) and not NOT_SECRET_TYPE.match(t) and t not in ALL_INDIRECT) or t in inline
            if secret_t and a not in inline and not NOT_SECRET_TYPE.match(a):
                inline.add(a)
                ref.add(a)
                SECRET_FIELDS.pop(a, None)
                grew = True
            elif t in ref and a not in ref:
                ref.add(a)
                if t in SECRET_FIELDS:
                    SECRET_FIELDS[a] = SECRET_FIELDS[t]
                grew = True
    return inline, ref


def secret_param(pname, ptype, fi, pos, crypto=False):
    """None, or a short reason the parameter holds a secret."""
    if is_byte_slice(ptype):
        return pname if secret_name(pname, crypto) else None
    t = pointee(ptype) if is_pointer(ptype) else ptype
    if t.strip() in ("@This()",):
        tn = resolve_self(None, fi, pos)
    else:
        tn = resolve_self(type_name(t), fi, pos) if type_name(t) in ("Self",) else type_name(t)
    if tn and tn in ALL_INDIRECT and tn not in DERIVED and SECRET_TYPE.match(tn):
        return "&" + tn
    std_t = bool(re.match(r"^\??\s*std\.", t.strip()))  # std's type, not a module namesake
    if tn and ((SECRET_TYPE.match(tn) and not NOT_SECRET_TYPE.match(tn)) or (tn in DERIVED and not std_t)):
        return tn
    if tn and tn in DERIVED_REF and not std_t:
        return "&" + tn  # touches a secret; a by-value copy copies only pointers
    if secret_name(pname, crypto) and is_byte_array(t):
        return pname
    return None


def secret_ret(fname, ret, fi, pos):
    r = ret
    if "!" in r:
        r = r.rsplit("!", 1)[1]
    r = r.strip().lstrip("?").strip()
    if r == "Self":
        r = resolve_self("Self", fi, pos) or r
    tn = type_name(r)
    if tn and ((SECRET_TYPE.match(tn) and not NOT_SECRET_TYPE.match(tn)) or tn in DERIVED):
        return tn
    if is_byte_array(r) and SECRET_RET_FN.search(fname) and not PUBLIC_FN.search(fname):
        return r
    return None


TRIVIAL_CALL = re.compile(r"(?<![@\w.])([A-Za-z_][\w.]*)\s*\(")


def is_trivial(body):
    """No call except builtins (`@memcpy`, `@as`) and wipes."""
    for m in TRIVIAL_CALL.finditer(body):
        callee = m.group(1)
        last = callee.rsplit(".", 1)[-1]
        if last in ("if", "while", "for", "switch", "return", "catch", "orelse", "struct", "union", "enum"):
            continue
        if last in WIPE_FNS or last in ("asBytes", "sliceAsBytes", "asSlice"):
            continue
        return False
    return True


BURN = re.compile(r"(?i)burn")
SWITCH = re.compile(r"(?<![\w.@])switch\s*\(")
CAPTURE = re.compile(r"=>\s*\|\s*\*?(\w+)")


def switch_arms(body):
    """[(outside text, [arm, ...]) ...]: every `switch (...) { ... }` of `body`
    with its arms (`pattern => expr`, the patterns of a multi-pattern arm kept
    with their expression), and the body text with every switch blanked."""
    out, outside, i = [], [], 0
    for m in SWITCH.finditer(body):
        if m.start() < i:
            continue  # nested in a switch already taken
        pe = match_close(body, m.end() - 1)
        k = pe
        while k < len(body) and body[k] in " \t\n":
            k += 1
        if k >= len(body) or body[k] != "{":
            continue
        be = match_close(body, k)
        arms, pend = [], ""
        for part in split_top(body[k + 1 : be - 1]):
            if "=>" not in part:
                pend += part + ", "
                continue
            arms.append(pend + part)
            pend = ""
        out.append(arms)
        outside.append(body[i : m.start()])
        i = be
    outside.append(body[i:])
    return " ".join(outside), out


_CALL =re.compile(r"(?<![\w@])(\w+)\s*\(|@call\(\s*\.\w+\s*,\s*(?:\w+\.)*(\w+)\s*,")


class CALL:
    """Names called in a body: `name(` and `@call(.modifier, name, ...)` (an
    out-of-line call is still a call into whatever burns below it)."""

    @staticmethod
    def findall(body):
        return [a or b for a, b in _CALL.findall(body)]


MODULE_FILES = {}


def module_files(module):
    """(src dir, {path: FileInfo}) of a module, parsed once per run (a module is
    read again as every dependent's dependency)."""
    if module not in MODULE_FILES:
        MODULE_FILES[module] = _module_files(module)
    return MODULE_FILES[module]


def _module_files(module):
    src_dir = os.path.join(REPO, "modules", module, "src")
    files = {}
    if not os.path.isdir(src_dir):
        return src_dir, files
    for root, _, names in os.walk(src_dir):
        for n in sorted(names):
            if n.endswith(".zig") and not SKIP_FILE.search(n):
                p = os.path.join(root, n)
                with open(p, encoding="utf-8") as fh:
                    files[os.path.normpath(p)] = FileInfo(p, fh.read())
    return src_dir, files


def public_surface(src_dir, files):
    """(files public in full, {file: set of exported names})."""
    root = os.path.normpath(os.path.join(src_dir, "root.zig"))
    if root not in files:
        return set(files), {}
    whole = {root}
    partial = {}
    todo = [root]
    while todo:
        f = todo.pop()
        fi = files[f]
        aliases = {}
        for m in IMPORT_ANY.finditer(fi.src):
            aliases[m.group(1)] = os.path.normpath(os.path.join(os.path.dirname(f), m.group(2)))
        for m in IMPORT_WHOLE.finditer(fi.src):
            t = aliases.get(m.group(1))
            if t in files and t not in whole:
                whole.add(t)
                todo.append(t)
        for m in REEXPORT.finditer(fi.src):
            t = aliases.get(m.group(2))
            if t in files and t not in whole:
                partial.setdefault(t, set()).add(m.group(3).split(".")[0])
                partial[t].add(m.group(3).split(".")[-1])
    return whole, partial


def module_deps():
    """{module: [deps]} from build.zig's module table (`.deps`, not `test_deps`)."""
    out = {}
    with open(os.path.join(REPO, "build.zig"), encoding="utf-8") as fh:
        for line in fh:
            m = re.search(r'\.\{\s*\.name\s*=\s*"([^"]+)"(.*)\}', line)
            if not m:
                continue
            d = re.search(r'(?<!test_)\.deps\s*=\s*&\.\{([^}]*)\}', m.group(2))
            out[m.group(1)] = re.findall(r'"([^"]+)"', d.group(1)) if d else []
    return out


DEPS = None
BURNED_PUB = {}


def burned_pub_names(module):
    """Public functions of `module` that burn (own closure), cached. A call
    from a dependent module to one of them is a burned call."""
    if module not in BURNED_PUB:
        BURNED_PUB[module] = set()  # cycle guard
        # scan_module fills the per-module globals; the caller's must survive.
        saved = (set(DERIVED), set(DERIVED_REF), dict(SECRET_FIELDS), set(ALL_INDIRECT))
        try:
            BURNED_PUB[module] = scan_module(module, want_burned=True)
        finally:
            DERIVED.clear(); DERIVED.update(saved[0])
            DERIVED_REF.clear(); DERIVED_REF.update(saved[1])
            SECRET_FIELDS.clear(); SECRET_FIELDS.update(saved[2])
            ALL_INDIRECT.clear(); ALL_INDIRECT.update(saved[3])
    return BURNED_PUB[module]


def crypto_modules():
    """Modules whose build.zig row lists the `crypto` lib."""
    out = set()
    with open(os.path.join(REPO, "build.zig"), encoding="utf-8") as fh:
        for m in re.finditer(r'\.name\s*=\s*"([^"]+)"\s*,\s*\.libs\s*=\s*&\.\{([^}]*)\}', fh.read()):
            if '"crypto"' in m.group(2):
                out.add(m.group(1))
    return out


CRYPTO = None
STD_KEYED = re.compile(r"std\.crypto\.(auth|aead|kdf|sign|dh|ecc|core\.aes|stream)\b")


def scan_module(module, want_burned=False):
    global CRYPTO, DEPS
    if CRYPTO is None:
        CRYPTO = crypto_modules()
    if DEPS is None:
        DEPS = module_deps()
    src_dir, files = module_files(module)
    # `key` names a secret in a `crypto`-lib module, and in any module whose
    # own code keys a std MAC/AEAD/KDF/signature/DH with it (stun's
    # MESSAGE-INTEGRITY HMAC key is a `net` module's `key: []const u8`).
    crypto = module in CRYPTO or any(STD_KEYED.search(fi.src) for fi in files.values())
    # A type the module defines as an `enum` holds no secret, whatever its
    # name: indicators' `Seed` is the seeding strategy of a moving average
    # (2026-11-23: 60 false findings). A name is excluded only when every
    # definition of it in the module is an enum or an alias of one.
    global NOT_SECRET_TYPE
    enums = set()
    for fi in files.values():
        enums.update(re.findall(r"\bconst\s+([A-Z]\w*)\s*=\s*enum\b", fi.src))
    for fi in files.values():
        for a, t in re.findall(r"\bconst\s+([A-Z]\w*)\s*=\s*(?:[\w]+\.)+([A-Z]\w*)\s*;", fi.src):
            if t in enums:
                enums.add(a)
    others = set()
    for fi in files.values():
        for name, rhs in re.findall(r"\bconst\s+([A-Z]\w*)\s*=\s*([^;\n]*)", fi.src):
            if name in enums and not re.match(r"enum\b|(?:[\w]+\.)+[A-Z]\w*\s*$", rhs.strip()):
                others.add(name)
    enums -= others
    NOT_SECRET_TYPE = re.compile(NOT_SECRET_TYPE_SRC + (r"|^(" + "|".join(sorted(enums)) + r")$" if enums else ""))
    DERIVED.clear()
    DERIVED_REF.clear()
    inl, ref = derive_secret_types(files, crypto)
    DERIVED.update(inl)
    DERIVED_REF.update(ref - inl)
    whole, partial = public_surface(src_dir, files)
    fn_names = set()
    entries = []
    bodies = {}
    qbodies = {}  # (innermost container, name) -> bodies
    for f, fi in files.items():
        for name, params, ret, body, pos, is_pub in all_fns(fi):
            bodies.setdefault(name, []).append(body)
            enc = fi.enclosing(pos)
            if enc:
                qbodies.setdefault((enc[0], name), []).append(body)
            if not is_pub:
                continue
            fn_names.add(name)
            if f in whole:
                public = True
            elif f in partial:
                names = partial[f]
                public = name in names or any(c in names for c in fi.enclosing(pos))
            else:
                public = False
            entries.append((f, fi, name, params, ret, body, pos, public))
    # A function is burned when its body burns or calls a burned function
    # (by name, to a fixpoint). By name, so two `sign`s in two containers
    # share a verdict -- the stack probe is what checks the depth.
    burned = {n for n, bs in bodies.items() if any(BURN.search(b) for b in bs)}
    # Burns inside a dependency count, but only through a QUALIFIED call:
    # `k256.sign(` (or `K.sign(` after `const K = k256.Thing;`) from bip32 runs
    # under k256's own burn. Bare names do not: `encrypt(`/`initEnc(` match
    # burned functions of half the crypto deps and hid real findings.
    dep_burned = set()
    seen, todo = set(), list(DEPS.get(module, []))
    while todo:
        d = todo.pop()
        if d in seen or not os.path.isdir(os.path.join(REPO, "modules", d)):
            continue
        seen.add(d)
        todo.extend(DEPS.get(d, []))
        dep_burned |= burned_pub_names(d)
    dep_aliases = set()
    for fi in files.values():
        names = {m.group(1) for m in re.finditer(r'\bconst\s+(\w+)\s*=\s*@import\("([^".]+)"\)', fi.src) if m.group(2) in seen}
        for _ in range(4):
            more = {m.group(1) for m in re.finditer(r"\bconst\s+(\w+)\s*=\s*(\w+)(?:\.\w+)+\s*;", fi.src) if m.group(2) in names}
            if more <= names:
                break
            names |= more
        dep_aliases |= names
    dep_call = None
    if dep_aliases and dep_burned:
        dep_call = re.compile(
            r"\b(?:" + "|".join(map(re.escape, sorted(dep_aliases))) + r")(?:\.\w+)*\.(?:"
            + "|".join(map(re.escape, sorted(dep_burned))) + r")\s*\("
        )
    for n, bs in bodies.items():
        if dep_call and any(dep_call.search(b) for b in bs):
            burned.add(n)
    # A QUALIFIED call `T.name(` to a container `T` of this module resolves to
    # that container's own `name`, not to every `name` the module has: rsa's
    # `marshal.privateDer` calls `RevWriter.init(out)`, a plain constructor,
    # and inherited the burn of `Blowfish.init` by name (2026-11-26: the
    # private-key serializers shipped with no burn and passed this gate).
    # A pair is burned when one of its bodies burns or calls a burned name.
    qburned = {
        q for q, bs in qbodies.items()
        if any(BURN.search(b) or (dep_call and dep_call.search(b)) for b in bs)
    }

    parsed = {}  # body -> {callee: [qualifier or ""]}, parsed once

    def eff_calls(body):
        pc = parsed.get(body)
        if pc is None:
            pc = {}
            for c in set(CALL.findall(body)):
                pc[c] = re.findall(r"(?<![\w.])([A-Za-z_]\w*\.)?" + re.escape(c) + r"\s*\(", body)
            parsed[body] = pc
        out = set()
        for c, quals in pc.items():
            if any(not q or (q[:-1], c) not in qbodies or (q[:-1], c) in qburned for q in quals):
                out.add(c)
            elif not quals:
                out.add(c)  # `@call(.m, f, ...)` or a deeper chain: keep by name
        return out

    calls = {n: set().union(*(eff_calls(b) for b in bs)) - {n} for n, bs in bodies.items()}
    # A THIN wrapper: every body under this name is short (a line or two of
    # argument shaping around one call). A long body that reaches a burn on one
    # path (opcua's `Channel.call`) is not burned on the others.
    thin = {n: all(len(" ".join(b.split())) <= 600 for b in bs) for n, bs in bodies.items()}
    # Propagate only through thin PUBLIC wrappers (`sign` -> `signWithPrefix` ->
    # `signFormat`, each a pub fn): a private helper that reaches a burn on
    # SOME path (opcua's `Channel.call` decrypts with RSA only for an OPN
    # message) must not make every caller look burned.
    grew = True
    while grew:
        grew = False
        for n, cs in calls.items():
            if n in fn_names and n not in burned and thin.get(n) and not cs.isdisjoint(burned):
                burned.add(n)
                grew = True
        for q, bs in qbodies.items():
            if q not in qburned and any(not (eff_calls(b) - {q[1]}).isdisjoint(burned) for b in bs):
                qburned.add(q)
                grew = True
    if want_burned:
        return {e[2] for e in entries if e[2] in burned}
    findings = burn_frame_findings(module, files, seen)
    for f, fi, name, params, ret, body, pos, public in entries:
        if not public:
            continue
        byval, touches = [], []
        for prm in params:
            if ":" not in prm:
                continue
            pn, pt = prm.split(":", 1)
            pn = re.sub(r"\b(comptime|noalias)\b", "", pn).strip()
            pt = norm_type(pt)
            if pt in ("type", "anytype") or pn == "_":
                continue
            why = secret_param(pn, pt, fi, pos, crypto)
            dt = why.lstrip("&") if why else None
            if dt in SECRET_FIELDS and body:
                flds = SECRET_FIELDS[dt]
                uses_field = any(re.search(r"\." + re.escape(f) + r"\b", body) for f in flds)
                passes_on = re.search(r"[(,]\s*&?" + re.escape(pn) + r"\s*[,)]", body)
                if not uses_field and not passes_on:
                    why = None
            if why:
                touches.append(pn)
                if not is_pointer(pt) and not why.startswith("&"):
                    byval.append(f"{pn}:{why}")
        rs = secret_ret(name, ret, fi, pos)
        if not touches and not rs:
            continue
        line = fi.line_of(pos)
        marker = fi.marker_above(line)
        if marker is not None:
            if not marker.strip():
                findings.append((module, os.path.relpath(f, REPO), line, name, "marker-without-reason", ""))
            continue
        twin = (name + "Into") in fn_names
        rel = os.path.relpath(f, REPO)
        enc = fi.enclosing(pos)
        # The key names the container too: two `sign`s in one file (webhooksig's
        # `standard.sign` and `stripe.sign`) are two rows, not one.
        qual = ".".join(list(reversed(enc)) + [name])
        if byval and not twin:
            findings.append((module, rel, line, qual, "byval", ",".join(byval)))
        if rs and not twin:
            findings.append((module, rel, line, qual, "ret", rs))
        if name in WIPE_FNS or not body:
            continue
        # Per ARM of a `switch` (2026-12-08): a body is not burned because SOME
        # arms burn. dnssec's `signRrset` signed RSA/Ed448 through burned
        # dependency calls and P-256/P-384/Ed25519 through std's `kp.sign`,
        # which matched the module's burned `sign` BY NAME; the whole function
        # read as burned and shipped with no burn (2026-11-27). Unless the text
        # outside the switches burns, an arm that does work must burn on its
        # own, and a call through the arm's capture (`|kp| kp.sign(`) is a
        # method of the captured value's type, never a burn by name.
        outside, sws = switch_arms(body)
        if not BURN.search(outside):
            def arm_burned(arm):
                if BURN.search(arm) or (dep_call and dep_call.search(arm)):
                    return True
                cap = CAPTURE.search(arm)
                cs = eff_calls(arm) - {name}
                if cap:
                    cs -= set(re.findall(r"(?<![\w.])" + re.escape(cap.group(1)) + r"\.(\w+)\s*\(", arm))
                return not cs.isdisjoint(burned)
            bad = []
            for arms in sws:
                verdicts = [(a, arm_burned(a)) for a in arms if not is_trivial(a.split("=>", 1)[1])]
                if any(v for _, v in verdicts):
                    bad += [a.split("=>", 1)[0].strip() for a, v in verdicts if not v]
            arms_ok = fi.marker_above(line, ARMS_MARKER) if bad else None
            if bad and arms_ok is not None and not arms_ok.strip():
                findings.append((module, rel, line, qual, "marker-without-reason", "burn-arms-ok"))
            elif bad and arms_ok is None:
                findings.append((module, rel, line, qual, "noburn-arm", ";".join(bad)))
                continue
        if BURN.search(body) or is_trivial(body):
            continue
        if touches == ["self"] and not rs and ACCESSOR.match(name):
            continue
        if not (eff_calls(body) - {name}).isdisjoint(burned):
            continue
        # A QUALIFIED call to the same name on another container is not
        # recursion: voprf's `OprfServer.blindEvaluate` calls
        # `Self.blindEvaluate`, the burned protocol function (2026-11-23:
        # 5 false findings). The name is burned through that other body.
        if name in burned and any(
            q not in enc and q not in ("self", "s")
            for q in re.findall(r"\b([A-Za-z_]\w*)\." + re.escape(name) + r"\s*\(", body)
        ):
            continue
        if dep_call and dep_call.search(body):
            continue
        findings.append((module, rel, line, qual, "noburn", ",".join(touches) or rs))
    return findings


NOINLINE_FN = re.compile(r"\bnoinline\s+fn\s+(\w+)\s*\(")
DEFER_KW = re.compile(r"(?<![\w.])defer\b")
FRAME_MARKER = re.compile(r"burn-frame-ok:\s*(\S.*)?$")
# Calls that put nothing secret in the caller's frame: views over memory the
# caller already owns, and the wipes themselves.
FRAME_SAFE_CALLS = WIPE_FNS | {"asBytes", "sliceAsBytes", "asSlice", "bytesAsSlice", "bytesAsValue", "assert"}
NOINLINE_NAMES = {}  # module -> names declared `noinline fn`


def noinline_names(module):
    if module not in NOINLINE_NAMES:
        _, files = module_files(module)
        NOINLINE_NAMES[module] = {n for fi in files.values() for n in NOINLINE_FN.findall(fi.src)}
    return NOINLINE_NAMES[module]


def statement_end(s, i):
    """End of the statement starting at s[i]: the `;` at depth 0, or the end
    of a `{...}` block that opens it (`defer { ... }`)."""
    j = i
    n = len(s)
    while j < n and s[j] in " \t\n":
        j += 1
    if j < n and s[j] == "{":
        return match_close(s, j)
    while j < n:
        c = s[j]
        if c in "([{":
            j = match_close(s, j)
            continue
        if c == ";":
            return j + 1
        j += 1
    return n


def top_level_defers(body):
    """Positions of the `defer` keywords directly in the fn body's own block
    (depth 1), in one pass over the body."""
    want = [m for m in DEFER_KW.finditer(body)]
    if not want:
        return []
    out, k, d, in_str = [], 0, 0, False
    for i, c in enumerate(body):
        while k < len(want) and want[k].start() == i:
            if d == 1:
                out.append(want[k])
            k += 1
        if k == len(want):
            break
        if in_str:
            if c == '"' or c == "\n":
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "{":
            d += 1
        elif c == "}":
            d -= 1
    return out


def burn_frame_findings(module, files, deps):
    """`burnframe`: a function that burns the dead stack with a `defer` in its
    OWN frame must run its secret-holding work one frame down, through a
    `noinline fn` (or `@call(.never_inline, ...)`).

    Why (owner decision 2026-11-27): the burn zeroes the stack BELOW the
    frame it runs in. Whatever an inlined callee leaves in the burning frame
    itself sits above the burned region and survives. Whether LLVM inlines a
    plain `fn` there depends on how many call sites the binary has: blindrsa's
    `blindCore` (not yet `noinline`) was inlined into `blind` in a consumer-
    shaped build with one call site and left r^-1 17.8 KiB above the burn,
    while the full test binary, with every call site compiled in, kept it out
    of line and the stack probe stayed green. A probe cannot cover every
    consumer's inlining; this rule removes the dependence on it.

    Every call left in such a body (outside the `defer` statements) must be a
    builtin, a wipe, a view (`asBytes`), a `noinline fn` of the module or of a
    dependency (by name), or `@call(.never_inline, ...)`. Anything else -- a
    vtable call that cannot inline, say -- takes `// burn-frame-ok: <reason>`
    on the call's line or the comment line(s) directly above it."""
    out = []
    names = set(noinline_names(module))
    for d in deps:
        if os.path.isdir(os.path.join(REPO, "modules", d)):
            names |= noinline_names(d)
    for f, fi in files.items():
        rel = os.path.relpath(f, REPO)
        for name, _params, _ret, body, pos, _is_pub in all_fns(fi):
            if not body:
                continue
            spans = []
            burns = False
            if "defer" not in body:
                continue
            for m in top_level_defers(body):
                e = statement_end(body, m.end())
                spans.append((m.start(), e))
                stmt = body[m.end() : e]
                if BURN.search(stmt):
                    burns = True
            if not burns:
                continue
            # Blank the defer statements, then look at every call left.
            rest = list(body)
            for a, e in spans:
                for k in range(a, e):
                    if rest[k] != "\n":
                        rest[k] = " "
            rest = "".join(rest)
            body_line = fi.line_of(pos + fi.src[pos:].find(body))
            bad = []

            def flag(at, callee):
                line = body_line + rest.count("\n", 0, at)
                if frame_marker(fi, line) is None:
                    bad.append((line, callee))

            for m in TRIVIAL_CALL.finditer(rest):
                callee = m.group(1)
                last = callee.rsplit(".", 1)[-1]
                if last in ("if", "while", "for", "switch", "return", "catch", "orelse", "struct", "union", "enum", "error"):
                    continue
                if last in FRAME_SAFE_CALLS or last in names:
                    continue
                flag(m.start(), callee)
            # `@call(.never_inline, f, ...)` passes: TRIVIAL_CALL skips `@call(`
            # and never sees `f` (no `(` follows it). `.auto`/`.always_inline`
            # are the same exposure as `f(...)`.
            for m in re.finditer(r"@call\(\s*\.(?!never_inline\b)\w+\s*,\s*([\w.]+)\s*,", rest):
                if m.group(1).rsplit(".", 1)[-1] not in names:
                    flag(m.start(), m.group(1))
            if not bad:
                continue
            qual = ".".join(list(reversed(fi.enclosing(pos))) + [name])
            out.append((module, rel, bad[0][0], qual, "burnframe", ",".join(sorted({c for _, c in bad}))))
    return out


def frame_marker(fi, line):
    """`burn-frame-ok:` on raw line `line` or in the comment lines directly above it."""
    t = fi.raw_lines[line - 1] if line - 1 < len(fi.raw_lines) else ""
    m = FRAME_MARKER.search(t)
    if m:
        return m.group(1) or ""
    i = line - 2
    while i >= 0:
        t = fi.raw_lines[i].strip()
        if not t.startswith("//"):
            return None
        m = FRAME_MARKER.search(t)
        if m:
            return m.group(1) or ""
        i -= 1
    return None


def key(fd):
    module, rel, _line, name, kind, _why = fd
    return f"{module}\t{rel}:{name}\t{kind}"


def read_baseline():
    rows = set()
    if os.path.exists(BASELINE):
        with open(BASELINE, encoding="utf-8") as fh:
            for line in fh:
                line = line.rstrip("\n")
                if line and not line.startswith("#"):
                    rows.add(line)
    return rows


HEADER = """\
# Known findings of scripts/checks/check-secret-api.py, burned down by the
# dead-stack campaign (2026-10). `--ratchet` fails on a
# finding NOT listed here and on a row here that no longer fires -- delete it.
# Never add a row by hand to get a new module past the gate: fix the shape,
# or put `secret-api-ok: <reason>` above the function.
#
# module<TAB>file:function<TAB>kind (byval | ret | noburn | noburn-arm | burnframe)
"""


def main():
    args = sys.argv[1:]
    only = None
    for a in args:
        if a.startswith("--modules="):
            only = [m for m in a.split("=", 1)[1].split(",") if m]
    modules = only or sorted(os.listdir(os.path.join(REPO, "modules")))
    findings = []
    for m in modules:
        if not os.path.isdir(os.path.join(REPO, "modules", m)):
            print(f"check-secret-api: no such module: {m}", file=sys.stderr)
            return 2
        findings.extend(scan_module(m))

    if "--update-baseline" in args:
        if only is not None:
            print("check-secret-api: --update-baseline rewrites the whole file; it takes no --modules", file=sys.stderr)
            return 2
        with open(BASELINE, "w", encoding="utf-8") as fh:
            fh.write(HEADER)
            for k in sorted({key(f) for f in findings}):
                fh.write(k + "\n")
        print(f"check-secret-api: {len(findings)} finding(s) written to the baseline")
        return 0

    if "--prune" in args:
        base = read_baseline()
        got = {key(f) for f in findings}
        scanned = set(modules)
        keep = {b for b in base if b.split("\t", 1)[0] not in scanned or b in got}
        new = sorted(got - base)
        with open(BASELINE, "w", encoding="utf-8") as fh:
            fh.write(HEADER)
            for k in sorted(keep):
                fh.write(k + "\n")
        print(f"check-secret-api: pruned {len(base) - len(keep)} fixed row(s), {len(keep)} left")
        for k in new:
            print(f"NEW  {k}  -- not added: fix it or mark it", file=sys.stderr)
        return 1 if new else 0

    if "--summary" in args:
        per = {}
        for f in findings:
            per.setdefault(f[0], {}).setdefault(f[4], 0)
            per[f[0]][f[4]] += 1
        for m in sorted(per, key=lambda m: -sum(per[m].values())):
            print(f"{m:22s} {sum(per[m].values()):4d}  " + " ".join(f"{k}={v}" for k, v in sorted(per[m].items())))
        print(f"total {len(findings)} in {len(per)} modules")
        return 1 if findings else 0

    if "--ratchet" in args:
        base = read_baseline()
        if only is not None:
            base = {b for b in base if b.split("\t", 1)[0] in only}
        got = {key(f): f for f in findings}
        new = [got[k] for k in sorted(got) if k not in base]
        gone = sorted(base - set(got))
        for module, rel, line, name, kind, why in new:
            print(f"NEW  {rel}:{line} {name}: {kind} ({why})", file=sys.stderr)
        for k in gone:
            print(f"GONE {k}  -- fixed? delete the row from secret-api-baseline.txt", file=sys.stderr)
        if new or gone:
            return 1
        print(f"check-secret-api: {len(got)} known finding(s), none new")
        return 0

    for module, rel, line, name, kind, why in findings:
        print(f"{rel}:{line} {name}: {kind} ({why})")
    print(f"check-secret-api: {len(findings)} finding(s)", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
