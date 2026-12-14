#!/usr/bin/env python3
"""check-raw-errno — a raw Linux syscall's result must not go to `std.posix.errno`.

WHY THIS EXISTS
---------------
`std.os.linux.*` returns `-errno` in the result; `std.os.linux.errno(rc)` reads
it. `std.posix.errno(rc)` is the same function ONLY while the program does not
link libc. With libc it treats nothing but `rc == -1` as a failure and then
reads libc's own `errno`, which a raw syscall never sets. So the mix-up passes
every test here (the modules are tested without libc) and breaks in the
consumer that links libc: `procrun`'s guard against signalling a recycled pid
never fired, and its PATH search under an rlimit always took the first
directory (found 2026-12-14, five places, when a test lane linked libc).

WHAT IT CHECKS
--------------
Each `posix.errno(ARG)` (through `const` aliases of `std.posix` and of the
function) in `.zig` files under `modules/`, `example-apps/` and `scripts/`. It is
refused when ARG is
  * a call on `std.os.linux` (or a `const` alias of it),
  * a call of a function of the same file that is declared to return `usize`
    (what a raw syscall returns; a libc one returns `c_int` or `isize`),
  * a name whose nearest declaration or assignment above is one of these, or
    which is declared `: usize`.
`std.posix.system.*` is right with `posix.errno` in both builds and passes.

WHAT IT CANNOT SEE
------------------
A raw result that arrives through another file's function or a struct field.

The self-test runs on every call.
"""
import re
import sys
from pathlib import Path

LOOK_BACK = 60  # lines searched above the call for the argument's declaration
STRING_RE = re.compile(r'"(?:\\.|[^"\\])*"')


def code(line):
    """The line without string literals and `//` comments."""
    if line.lstrip().startswith("\\\\"):
        return ""
    line = STRING_RE.sub('""', line)
    i = line.find("//")
    return line if i < 0 else line[:i]


def aliases(text, seed):
    """`seed` plus every `const X = <one of them>;` name, transitively."""
    names = set(seed)
    while True:
        alt = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
        new = set(re.findall(r'\bconst\s+(\w+)\s*=\s*(?:' + alt + r')\s*;', text)) - names
        if not new:
            return names
        names |= new


def call_re(names):
    alt = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    return re.compile(r'(?<![\w.])(?:' + alt + r')')


def argument(text, start):
    """The text from `start` (just after `(`) to the matching `)`."""
    depth = 1
    for i in range(start, len(text)):
        depth += (text[i] == "(") - (text[i] == ")")
        if depth == 0:
            return text[start:i].strip()
    return text[start:].strip()


def scan(raw):
    """Yield (lineno, argument) for each refused call in one file's text."""
    if "errno" not in raw:
        return
    lines = [code(l) for l in raw.split("\n")]
    text = "\n".join(lines)
    posix = aliases(text, {"std.posix", "posix"})
    errno = aliases(text, {f"{p}.errno" for p in posix})
    linux = aliases(text, {"std.os.linux", "os.linux", "linux"})
    raw_call = re.compile(call_re(linux).pattern + r'\.(?!errno\b|E\b)[a-z]\w*\(')
    own = set(re.findall(r'\bfn\s+(\w+)\s*\([^{;]*?\)\s*(?:callconv\([^)]*\)\s*)?usize\s*\{', text))
    own_call = re.compile(r'(?<![\w.])(?:' + "|".join(sorted(own)) + r')\(') if own else None

    def is_raw(expr):
        if "posix.system" in expr:
            return False
        return bool(raw_call.search(expr) or (own_call and own_call.search(expr)))

    for m in re.finditer(call_re(errno).pattern + r'\(', text):
        arg = argument(text, m.end())
        line = text.count("\n", 0, m.start()) + 1
        if is_raw(arg):
            yield line, arg
            continue
        if not re.fullmatch(r'\w+', arg):
            continue
        name = re.escape(arg)
        typed = re.compile(r'(?<![\w.])' + name + r'\s*:\s*usize\b')
        assigned = re.compile(r'(?<![\w.])' + name + r'\s*(?::[^=,)]+)?=(?!=)')
        for j in range(line - 2, max(-1, line - 2 - LOOK_BACK), -1):
            if typed.search(lines[j]):
                yield line, f"{arg}, declared usize at line {j + 1}"
                break
            a = assigned.search(lines[j])
            if a:
                # The assigned expression, to its `;` (a few lines at most).
                expr = "\n".join([lines[j][a.end():]] + lines[j + 1:j + 12]).split(";")[0]
                if is_raw(expr):
                    yield line, f"{arg}, set at line {j + 1}"
                break


BAD = [
    "const rc = std.os.linux.access(p, 0);\nif (std.posix.errno(rc) != .SUCCESS) return;",
    "const L = std.os.linux;\nconst rc = L.waitid(.PID, id, &info, 0, null);\nswitch (std.posix.errno(rc)) {}",
    "return std.posix.errno(std.os.linux.kill(1, 0)) == .SUCCESS;",
    "const linux = std.os.linux;\nconst posix = std.posix;\nconst rc = linux.sendmsg(\n    fd,\n);\n_ = posix.errno(rc);",
    "const errno = std.posix.errno;\n_ = errno(std.os.linux.close(3));",
    "fn raw(x: u8) usize {\n}\nconst rc = raw(1);\n_ = std.posix.errno(rc);",
    "fn check(rc: usize) void {\n    _ = std.posix.errno(rc);\n}",
]
GOOD = [
    "const rc = std.posix.system.access(p, 0);\nif (std.posix.errno(rc) != .SUCCESS) return;",
    "const rc = std.os.linux.access(p, 0);\nif (std.os.linux.errno(rc) != .SUCCESS) return;",
    "const errno = std.os.linux.errno;\n_ = errno(std.os.linux.close(3));",
    "const rc = std.os.linux.close(3);\n}\nconst rc = std.posix.system.close(3);\n_ = std.posix.errno(rc);",
    "// std.posix.errno(std.os.linux.close(3))",
]


def self_test():
    for t in BAD:
        if len(list(scan(t))) != 1:
            return f"does not report:\n{t}"
    for t in GOOD:
        if list(scan(t)):
            return f"reports correct code:\n{t}"
    return None


def main() -> int:
    broken = self_test()
    if broken:
        print(f"check-raw-errno: self-test failed, the check {broken}")
        return 1
    hits = []
    files = 0
    for root in ("modules", "example-apps", "scripts"):
        for f in sorted(Path(root).rglob("*.zig")):
            # Build output and fetched packages (old copies of this repository).
            if any(p.startswith(".zig-cache") or p in ("zig-out", "zig-pkg") for p in f.parts):
                continue
            files += 1
            hits += [(str(f), n, a) for n, a in scan(f.read_text(errors="replace"))]
    if hits:
        for f, n, a in hits:
            print(f"{f}:{n}: `std.posix.errno` on a raw Linux syscall result ({' '.join(a.split())[:90]})")
        print()
        print("With libc linked, `std.posix.errno` looks only for -1 and reads libc's errno,")
        print("so this failure is taken for success. Use `std.os.linux.errno`, or call")
        print("`std.posix.system.*` if the code also runs on other systems.")
        return 1
    print(f"check-raw-errno: {files} files, no raw Linux syscall result goes to std.posix.errno")
    return 0


if __name__ == "__main__":
    sys.exit(main())
