#!/usr/bin/env python3
"""Count hash tables with std's fixed hash outside tests (CONVENTIONS.md §2.3).

Fails when a source file has more of them than hash-maps-allow.tsv allows.
`--list` prints every one with its line, `--write-baseline` rewrites the counts,
keeping the reasons.

Counted: every string map and set of std (`std.StringHashMap`, the array form,
`std.hash_map.String`, `std.array_hash_map.String`, `std.BufMap`, `std.BufSet`);
`std.AutoHashMap` and its relatives over anything but an integer of at most 64
bits, an enum, a pointer or a handle; and every other std table whose context
neither comes from keyedhash nor names it in its own declaration. Local aliases
(`const Map = std.StringHashMapUnmanaged;`) are followed.

A text match, not a type check: a table reached through another module's alias,
`std.process.Environ.Map` and a table of one's own are not seen.

A keyed map whose ids are validated UTF-8 before they reach it has no counting
test (no seed-independent Wyhash collision is valid UTF-8): this check is the
only thing that keeps such a map from going back to std's.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
ALLOW = ROOT / "scripts/checks/hash-maps-allow.tsv"

SPELLING = re.compile(
    r"(?<![\w.])std\.(?:"
    r"(?P<string>String(?:Array)?HashMap(?:Unmanaged)?|hash_map\.String(?:Unmanaged)?|array_hash_map\.String"
    r"|BufMap|BufSet|buf_map\.BufMap|buf_set\.BufSet)"
    r"|(?P<auto>Auto(?:Array)?HashMap(?:Unmanaged)?|hash_map\.Auto(?:Unmanaged)?|array_hash_map\.Auto)"
    r"|(?P<custom>(?:Array)?HashMap(?:Unmanaged)?|hash_map\.(?:HashMap(?:Unmanaged)?|Custom)"
    r"|array_hash_map\.(?:ArrayHashMap|Custom))"
    r")(?![\w])"
)
# `const Name = std.something;` (no call): a local name for a type or a namespace.
ALIAS = re.compile(r"^[ \t]*(?:pub )?const (\w+) = (std(?:\.\w+)+);[ \t]*$", re.M)
STD_IMPORT = re.compile(r'@import\("std"\)')
SCALAR = re.compile(r"(?:[iu](?:[0-9]|[1-5][0-9]|6[0-4])|[iu]size|bool)$")


def code_of(text):
    """One file's code: strings emptied, comments and top-level tests dropped."""
    out, in_test = [], False
    for line in STD_IMPORT.sub("std", text).splitlines():
        if in_test:
            in_test = line != "}"  # zig fmt closes a top-level block in column 0
            out.append("")
            continue
        if line.lstrip().startswith("\\\\"):
            out.append("")
            continue
        line = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])+\'', '""', line)
        line = line.split("//", 1)[0]
        if line.startswith(("test ", "test{")):
            in_test = not line.rstrip().endswith("}")  # `test {}` on one line
            out.append("")
            continue
        out.append(line)
    return "\n".join(out)


def expand_aliases(code):
    """Replaces every local alias of a std name by that name."""
    for _ in range(4):
        aliases = {m[1]: m[2] for m in ALIAS.finditer(code) if m[1] != "std"}
        if not aliases:
            return code
        # The declarations go, their line breaks stay.
        code = ALIAS.sub(lambda m: "" if m[1] in aliases else m[0], code)
        names = "|".join(map(re.escape, aliases))
        # Not a member access and not the name of a field or parameter.
        code = re.sub(rf"(?<![\w.@])({names})(?![\w])(?!\s*:)", lambda m: aliases[m[1]], code)
    return code


def arguments(code, at):
    """The arguments of the call opening at `code[at]`, split at top-level commas."""
    if at >= len(code) or code[at] != "(":
        return None
    depth, args, start = 0, [], at + 1
    for i in range(at, len(code)):
        c = code[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                args.append(code[start:i])
                return [a.strip() for a in args if a.strip()]
        elif c == "," and depth == 1:
            args.append(code[start:i])
            start = i + 1
    return None


def scalar(key, code, module):
    """Whether a key of this type is one number of at most 64 bits, or an address
    in memory: what the program chooses, or a space too small for octets."""
    if SCALAR.match(key) or key.startswith("*"):
        return True
    name = key.rsplit(".", 1)[-1]
    if name == "Handle":
        return True
    decl = re.compile(rf"\bconst {re.escape(name)} = ([^;{{]*)([;{{])")
    for source in (code, module):
        found = decl.findall(source)
        if found:
            return all(
                (end == ";" and (SCALAR.match(rhs.strip()) or rhs.strip().startswith("@Int(")))
                or (end == "{" and re.match(r"(?:enum|packed struct\((?:[iu]\w+)\))", rhs.strip()))
                for rhs, end in found
            )
    return False


def keyed_context(ctx, code, module):
    """Whether a context expression is keyedhash's, or one whose declaration
    names keyedhash (a key field, a hasher)."""
    if "keyedhash." in ctx:
        return True
    name = re.match(r"[\w.]*", ctx)[0].rsplit(".", 1)[-1]
    if not name:
        return False
    for source in (code, module):
        for m in re.finditer(rf"\b(?:const {name} = (?:extern |packed )?struct|fn {name}\()[^{{]*\{{", source):
            depth = 0
            for i in range(m.end() - 1, len(source)):
                depth += {"{": 1, "}": -1}.get(source[i], 0)
                if depth == 0:
                    break
            if "keyedhash." in source[m.end() : i]:
                return True
    return False


def maps(text, module=""):
    """(line, spelling) of every table with a fixed hash in one file's code.
    `module` is the code of the whole module, for type and context names."""
    code = expand_aliases(code_of(text))
    out = []
    for m in SPELLING.finditer(code):
        args = arguments(code, m.end())
        kind = m.lastgroup
        if kind == "auto" and args and scalar(args[0], code, module):
            continue
        if kind == "custom" and args and len(args) >= 3:
            ctx = args[2]
            if "std.hash_map.AutoContext" in ctx or "std.array_hash_map.AutoContext" in ctx:
                if scalar(args[0], code, module):
                    continue
            elif "StringContext" not in ctx or not ctx.startswith("std."):
                if keyed_context(ctx, code, module):
                    continue
        shown = m[0] + ("(" + ", ".join(args[:1] if kind != "custom" else args[:3]) + ")" if args else "")
        out.append((code.count("\n", 0, m.start()) + 1, " ".join(shown.split())))
    return out


def self_test():
    s = "var m: std.StringHashMapUnmanaged(u8) = .empty;"
    cases = [
        ("plain", s, 1),
        ("comment", "// " + s, 0),
        ("trailing comment", "const a = 1; // std.BufMap", 0),
        ("in a string", 'const a = "std.BufMap";', 0),
        ("inside a test", 'test "a" {\n    ' + s + "\n}\n", 0),
        ("code after a test", 'test "a" {\n    _ = 1;\n}\n\nfn f() void {\n    ' + s + "\n}\n", 1),
        ("after a one-line test", "test {}\n" + s, 1),
        ("nested braces in a test", 'test "b" {\n    {\n    }\n    ' + s + "\n}\n" + s, 1),
        ("string array", "x: std.StringArrayHashMap(u8),", 1),
        ("array_hash_map.String", "x: std.array_hash_map.String(u8),", 1),
        ("hash_map.String", "x: std.hash_map.StringUnmanaged(u8),", 1),
        ("BufMap", "x: std.BufMap,", 1),
        ("BufSet", "var s = std.BufSet.init(gpa);", 1),
        ("@import", 'x: @import("std").StringHashMap(u8),', 1),
        ("alias, two uses", "const M = std.StringHashMapUnmanaged;\na: M(u8),\nb: M(u16),", 2),
        ("alias of a namespace", "const ahm = std.array_hash_map;\na: ahm.String(u8),", 1),
        ("alias of an alias", "const hm = std.hash_map;\nconst M = hm.String;\na: M(u8),", 1),
        ("alias, unused", "const M = std.StringHashMapUnmanaged;", 0),
        ("StringContext", "a: std.HashMapUnmanaged([]const u8, u8, std.hash_map.StringContext, 80),", 1),
        ("StringContext over lines", "a: std.HashMap(\n    []const u8,\n    u8,\n    std.hash_map.StringContext,\n    80,\n),", 1),
        ("aliased StringContext", "const C = std.hash_map.StringContext;\na: std.HashMap([]const u8, u8, C, 80),", 1),
        ("keyedhash context", "a: std.HashMap([]const u8, u8, keyedhash.StringContext, 80),", 0),
        ("own context", "const C = struct {\n    x: u64,\n};\na: std.HashMapUnmanaged(K, u8, C, 80),", 1),
        ("own keyed context", "const C = struct {\n    key: keyedhash.Key,\n};\na: std.HashMapUnmanaged(K, u8, C, 80),", 0),
        ("generic keyed context", "fn C(comptime T: type) type {\n    return struct { k: keyedhash.Key };\n}\na: std.HashMap(K, u8, C(u8), 80),", 0),
        ("Custom", "a: std.array_hash_map.Custom(K, u8, Ctx, true),", 1),
        ("auto integer", "a: std.AutoHashMap(u64, void),\nb: std.AutoHashMapUnmanaged(u31, u8),", 0),
        ("auto wide integer", "a: std.AutoHashMap(u128, void),", 1),
        ("auto octets", "a: std.AutoHashMapUnmanaged([32]u8, void),", 1),
        ("auto array hash", "a: std.array_hash_map.Auto([6]u8, void),", 1),
        ("auto struct", "const K = struct { ip: [16]u8 };\na: std.AutoArrayHashMapUnmanaged(K, u8),", 1),
        ("auto unknown name", "a: std.AutoHashMap(other.Address, u8),", 1),
        ("auto enum", "const Id = enum(u32) { _ };\na: std.AutoHashMap(Id, u8),", 0),
        ("auto named integer", "const Id = u62;\na: std.AutoHashMap(Id, u8),", 0),
        ("auto pointer and handle", "a: std.AutoHashMap(*const T, u8),\nb: std.AutoHashMap(Io.File.Handle, u8),", 0),
        ("AutoContext over octets", "a: std.HashMap([8]u8, u8, std.hash_map.AutoContext([8]u8), 80),", 1),
        ("static string map", "a: std.StaticStringMap(u8),", 0),
    ]
    lines = 'test "a" {\n    _ = 1;\n}\nconst M = std.BufMap;\n\na: M,\n'
    if [line for line, _ in maps(lines)] != [6]:
        print(f"self-test line numbers: {maps(lines)}, want line 6")
        return 1
    bad = [(name, maps(text), want) for name, text, want in cases if len(maps(text)) != want]
    for name, got, want in bad:
        print(f"self-test {name}: counted {got}, want {want}")
    print(f"check-hash-maps self-test: {len(cases) - len(bad)}/{len(cases)}")
    return 1 if bad else 0


def found():
    out = {}
    for src in sorted(ROOT.glob("modules/*/src")):
        texts = {p: p.read_text(encoding="utf-8") for p in sorted(src.glob("**/*.zig"))}
        module = expand_aliases("\n".join(code_of(t) for t in texts.values()))
        for path, text in texts.items():
            if "test" in path.name or not ("HashMap" in text or "_map" in text or "Buf" in text):
                continue
            hits = maps(text, module)
            if hits:
                out[path.relative_to(ROOT).as_posix()] = hits
    return out


def allowed():
    out = {}
    if ALLOW.exists():
        for line in ALLOW.read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#"):
                path, count, reason = line.split("\t", 2)
                out[path] = (int(count), reason)
    return out


def main():
    if "--self-test" in sys.argv:
        return self_test()
    now, allow = found(), allowed()
    if "--list" in sys.argv:
        for path, hits in now.items():
            for line, spelling in hits:
                print(f"{path}:{line}: {spelling}")
        return 0
    if "--write-baseline" in sys.argv:
        rows = []
        for path, hits in now.items():
            count, reason = allow.get(path, (0, "not looked at yet"))
            if count and len(hits) > count:
                reason += f"; {len(hits) - count} not looked at yet"
            rows.append(f"{path}\t{len(hits)}\t{reason}")
        ALLOW.write_text("# file\tmaps allowed\treason\n" + "\n".join(rows) + "\n", encoding="utf-8")
        return 0
    bad = 0
    for path, hits in now.items():
        limit = allow.get(path, (0, ""))[0]
        if len(hits) > limit:
            bad += 1
            print(f"{path}: {len(hits)} hash table(s) with std's fixed hash, {limit} allowed:")
            for line, spelling in hits:
                print(f"  {line}: {spelling}")
    for path, (limit, _) in allow.items():
        if len(now.get(path, ())) < limit:
            print(f"note: {path}: fewer than allowed, lower {ALLOW.name}")
    if bad:
        print("Keys from a peer or a file need keyedhash, sorting or a cap (CONVENTIONS.md §2.3).")
        print("Keys only the program chooses: raise the count, with the reason.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
