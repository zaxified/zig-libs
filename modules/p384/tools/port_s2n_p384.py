#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regenerate `src/s2n_p384.zig` from AWS s2n-bignum's P-384 scalar
multiplications: fixed base, any point, and the double one of verification.

The recipe behind a committed artifact (CONVENTIONS §9), the twin of p521's
`tools/port_s2n_p521.py`: it turns five formally verified (HOL Light) x86-64
routines into Zig inline-asm strings, plus their two tables of multiples of G
as Zig constants. Usage:

    python3 -I tools/port_s2n_p384.py <dir with the five .S files and
        _internal_s2n_bignum_x86.h at the pinned commit> > src/s2n_p384.zig

What the port does, and nothing else (per routine):
  1. expands the C preprocessor macros (`cpp -P -undef -D__linux__ -D__ELF__`;
     the Windows-ABI prologue is not taken);
  2. drops what only a stand-alone function needs: the symbol and section
     directives, CFI annotations, the `endbr64` bytes and the function's own
     symbol label. Every `ret` is KEPT: the file is a main routine followed by
     local subroutines it `call`s, so the block `call`s the main routine
     itself (`call 98f`) and jumps over all of it when it returns (`jmp 99f`);
  3. takes the table out of `.rodata` into a Zig constant and hands its
     address over in r8: the one `lea REG, [rip+TABLE]` becomes
     `mov REG, [rsp+OFFSET]`, which reads the r8 the wrapper has pushed
     (OFFSET = the frame, the six pushes and the return address, computed
     here). This is the only instruction changed;
  4. renames the local labels to numeric ones, so a block can be emitted more
     than once in a binary. They start at 20: `10b` and `11b` would be binary
     numbers in Intel syntax;
  5. wraps the body: skip the 128-byte red zone first (the routine pushes and
     moves rsp inside a Zig function that may keep locals there), save and
     restore rdi, rsi, rdx, rcx and r8 (inputs the routine overwrites; LLVM
     forbids clobbering an input register);
  6. splits `;`-joined statements one per line and switches to Intel syntax
     for the body and back to AT&T after it.
"""
import hashlib
import os
import re
import subprocess
import sys

COMMIT = "662afc22c16f59e8c75d58b126958dc07be496a3"
# file stem, Zig name, sha256, `ret`s (main routine + subroutines), table
ROUTINES = [
    ("p384_jscalarmulbase", "mulbase",
     "e79e56c3760d10cc9e1562f7d66b64aad85d0d434eb6748229cda8af0e322327", 5, "mulbase_table"),
    ("p384_jscalarmulbase_alt", "mulbase_alt",
     "305d41fd1151da405dfe79e6f58e42e5f97a9a35c07948af0bb1741ad5551cb6", 5, "mulbase_table"),
    ("p384_jscalarmul", "mul",
     "3d26bfe2af721c975f387f85302ee1ad21b71035fd36bbf9057e68a9648f8ec7", 6, None),
    ("p384_jscalarmuldouble_VARIABLE_TIME", "muldouble_vartime",
     "5f4ba71921054f0af2e47974ee5e248937ce32d5fa3cedbb969f5901e4c321d5", 9, "muldouble_table"),
    ("p384_jscalarmuldouble_VARIABLE_TIME_alt", "muldouble_vartime_alt",
     "afd4417bdc45c7a7567b75ccd9631f6b147eddad9b42db8e3b5d54c760e0e362", 9, "muldouble_table"),
]
DOC = {
    "mulbase": [
        "rdi = res[18] (Jacobian x, y, z, plain values, six little-endian 64-bit",
        "words each), rsi = scalar[6], r8 = `mulbase_table`: res := scalar·G, z = 0",
        "exactly for the identity. Any 384-bit scalar. Constant time. Needs BMI2, ADX",
        "and AVX2. Clobbers rax, r9..r11, ymm0..ymm15, flags and memory below rsp - 128.",
    ],
    "mulbase_alt": ["`mulbase` on baseline x86-64 (SSE2; clobbers xmm0..xmm15)."],
    "mul": [
        "rdi = res[18], rsi = scalar[6], rdx = point[18] (Jacobian, values < p, on the",
        "curve or z = 0): res := scalar·point, z = 0 exactly for the identity. Any",
        "384-bit scalar. Constant time. Needs BMI2 and ADX. Clobbers rax, r9..r11,",
        "flags and memory below rsp - 128. Its `_alt` form is not taken: 14,000 lines",
        "for CPUs that `group.zig`'s own ladder serves.",
    ],
    "muldouble_vartime": [
        "rdi = res[18], rsi = scalar[6], rdx = point[18] (Jacobian, values < p, on",
        "the curve or z = 0), rcx = bscalar[6], r8 = `muldouble_table`:",
        "res := scalar·point + bscalar·G, z = 0 exactly for the identity. Any 384-bit",
        "scalars. VARIABLE TIME, public inputs only. Needs BMI2 and ADX. Clobbers rax,",
        "r9..r11, flags and memory below rsp - 128.",
    ],
    "muldouble_vartime_alt": ["`muldouble_vartime` on baseline x86-64."],
}
DROP = re.compile(
    r"^(\.intel_syntax|\.globl|\.hidden|\.type|\.text|\.balign|\.cfi_|\.size|\.section|\.byte 0xf3,0x0f,0x1e,0xfa$)"
)


def port(src_dir, stem, digest, rets, has_table):
    path = os.path.join(src_dir, stem + ".S")
    with open(path, "rb") as f:
        got = hashlib.sha256(f.read()).hexdigest()
    if got != digest:
        sys.exit(f"{path}: sha256 {got}, expected {digest} (commit {COMMIT})")
    pre = subprocess.run(
        ["cpp", "-P", "-undef", "-D__linux__", "-D__ELF__", "-x", "assembler-with-cpp", path],
        check=True, capture_output=True, text=True,
    ).stdout
    stmts = []
    for line in pre.splitlines():
        for s in line.split(";"):
            s = " ".join(s.split())
            if s and not DROP.match(s) and s != stem + ":":
                stmts.append(s)

    cut = stmts.index(stem + "_table:") if has_table else len(stmts)
    table = []
    for s in stmts[cut + 1:]:
        if not s.startswith(".quad "):
            sys.exit(f"unexpected statement in the table: {s}")
        table += [int(v, 16) for v in s[6:].split(",")]
    stmts = stmts[:cut]

    names = [s[:-1] for s in stmts if s.endswith(":")]
    if len(set(names)) != len(names) or not all(n.startswith("L" + stem + "_") for n in names):
        sys.exit(f"unexpected labels: {names}")
    num = {n: str(20 + k) for k, n in enumerate(names)}
    at = {s[:-1]: i for i, s in enumerate(stmts) if s.endswith(":")}

    pushes = frame = 0
    leas = 0
    out = []
    for i, s in enumerate(stmts):
        if s.endswith(":"):
            out.append(num[s[:-1]] + ":")
            continue
        m = re.fullmatch(r"(call|j[a-z]+) (L\w+)", s)
        if m:
            out.append(f"{m[1]} {num[m[2]]}{'b' if at[m[2]] < i else 'f'}")
            continue
        m = re.fullmatch(r"lea (\w+), \[rip\+" + stem + r"_table\]", s)
        if m:
            # Before the first subroutine, so the frame is the main routine's.
            if any(t == "ret" for t in stmts[:i]) or pushes != 6:
                sys.exit("the table address is not taken in the main routine")
            out.append(f"mov {m[1]}, [rsp+{frame + 8 * pushes + 8}]")
            leas += 1
            continue
        if has_table and not leas:
            pushes += s.startswith("push ")
            if re.match(r"(sub|add) rsp", s):
                frame += int(s.split(",")[1])
        if re.search(r"p384_|rip|[%$]", s):
            sys.exit(f"unexpected token left in: {s}")
        out.append(s)
    if leas != has_table or out[-1] != "ret" or out.count("ret") != rets:
        sys.exit(f"{stem}: {leas} table references, {out.count('ret')} ret statements, last {out[-1]}")

    regs = ["rsi", "rdx", "rcx", "rdi", "r8"]
    body = (
        [".intel_syntax noprefix", "lea rsp, [rsp-128]"] + ["push " + r for r in regs] + ["call 98f", "jmp 99f", "98:"]
        + out
        + ["99:"] + ["pop " + r for r in reversed(regs)] + ["lea rsp, [rsp+128]", ".att_syntax prefix"]
    )
    return body, table


def main() -> None:
    w = sys.stdout.write
    w("// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.\n")
    w("// SPDX-License-Identifier: MIT-0\n")
    w("//\n")
    w("// GENERATED by tools/port_s2n_p384.py — do not edit by hand.\n")
    w("//\n")
    w("// s2n-bignum's x86-64 P-384 scalar multiplications\n")
    w("// (https://github.com/awslabs/s2n-bignum, x86/p384/ at commit\n")
    w(f"// {COMMIT}), offered under\n")
    w("// `Apache-2.0 OR ISC OR MIT-0` and taken here under MIT-0, which places no\n")
    w("// condition on source or binaries:\n")
    for stem, _, digest, *_ in ROUTINES:
        w(f"//   {stem}.S\n//     sha256 {digest}\n")
    w("// The instructions are s2n-bignum's, in their order, but for the one that takes\n")
    w("// the table's address (now an argument); the port expands macros, drops\n")
    w("// function-level directives, renumbers the local labels and wraps the body (red\n")
    w("// zone skip, argument registers saved, the main routine reached by `call`) —\n")
    w("// see the generator's docstring and NOTICE. Every register not named as\n")
    w("// clobbered is restored.\n")
    tables = {}
    for stem, name, digest, rets, tab in ROUTINES:
        body, table = port(sys.argv[1], stem, digest, rets, tab is not None)
        if tab and tables.setdefault(tab, table) != table:
            sys.exit(f"{stem}: its table differs from the other form's")
        w("\n")
        for d in DOC[name]:
            w("/// " + d + "\n")
        w(f"pub const {name} =\n")
        for s in body:
            w("    \\\\" + s + "\n")
        w(";\n")
    for tab, doc in (
        ("mulbase_table", "The signed-comb digits' multiples of G for `mulbase`, affine, plain values."),
        ("muldouble_table", "The odd multiples of G for `muldouble_vartime`, affine, plain values."),
    ):
        v = tables[tab]
        w(f"\n/// {doc}\n")
        w(f"pub const {tab}: [{len(v)}]u64 align(64) = .{{\n")
        for i in range(0, len(v), 4):
            w("    " + " ".join(f"0x{x:016x}," for x in v[i:i + 4]) + "\n")
        w("};\n")


if __name__ == "__main__":
    main()
