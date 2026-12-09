#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regenerate `src/s2n_p256_arm64.zig` from AWS s2n-bignum's aarch64 `p256_montjscalarmul.S`.

The recipe behind a committed artifact (CONVENTIONS §9), the p256 twin of
`ct25519/tools/port_s2n_x25519_arm64.py`: it turns s2n-bignum's aarch64
Montgomery-Jacobian scalar multiplication (formally verified in HOL Light)
into one Zig inline-asm string, changing the instructions in no way. Usage:

    python3 -I tools/port_s2n_p256_arm64.py <dir with p256_montjscalarmul.S and
        _internal_s2n_bignum_arm.h at the pinned commit, both hash-checked> > src/s2n_p256_arm64.zig

What the port does, and nothing else:
  1. expands the C preprocessor macros (`cpp -P -undef -D__linux__ -D__ELF__`);
  2. drops what only stand-alone functions need: the BTI property note
     (`.pushsection` .. `.popsection`), symbol, type, size and section
     directives and CFI annotations;
  3. the file is one function followed by its two local subroutines
     (`p256_montjadd`, `p256_montjdouble`, reached by `bl`). The function's
     own `ret` (the first of exactly three) becomes `b 9f`, a jump past the
     subroutines to the wrapper's epilogue; the subroutines keep their `ret`
     (they return to the `bl` that called them, through x30, which the
     function saves and restores);
  4. renames the three local labels to numeric ones (1 main loop, 2 montjadd,
     3 montjdouble) so the block can be emitted more than once in a binary;
  5. wraps the body: x0..x2 saved below sp first (inputs the block
     overwrites; LLVM forbids clobbering an input register) and restored
     after `9:`. AAPCS64 on Linux has no red zone; every routine decrements sp
     before it writes below it;
  6. splits `;`-joined statements one per line.
"""
import hashlib
import os
import re
import subprocess
import sys

COMMIT = "67f472f3217d5b734e1e7a05d4cbc1477e7eec38"
SHA256 = "c3c11728f0be39460eac407c7839b888f23b039a2590266d1d848ec473ff32a0"
# The header defines the prologue/epilogue macros (CFI_PUSH2, CFI_DEC_SP, __LF,
# the BTI note): the frames the wrapper contract relies on. Pinned too.
SHA256_H = "12af7a50912e69337e4ab2debce0a09a9b335d197ab36ea234c97ae09d1d5036"
LABELS = {
    "Lp256_montjscalarmul_mainloop": "1",
    "Lp256_montjscalarmul_p256_montjadd": "2",
    "Lp256_montjscalarmul_p256_montjdouble": "3",
}
DROP = re.compile(r"^(\.globl|\.type|\.text|\.balign|\.cfi_|\.size|\.section|p256_montjscalarmul:$)")


def sha(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main() -> None:
    src_dir = sys.argv[1]
    path = os.path.join(src_dir, "p256_montjscalarmul.S")
    hpath = os.path.join(src_dir, "_internal_s2n_bignum_arm.h")
    if sha(path) != SHA256:
        sys.exit(f"{path}: sha256 {sha(path)}, expected {SHA256} (commit {COMMIT})")
    if sha(hpath) != SHA256_H:
        sys.exit(f"{hpath}: sha256 {sha(hpath)}, expected {SHA256_H} (commit {COMMIT})")
    pre = subprocess.run(
        ["cpp", "-P", "-undef", "-D__linux__", "-D__ELF__", "-x", "assembler-with-cpp", path],
        check=True, capture_output=True, text=True,
    ).stdout

    stmts = []
    in_note = False
    for line in pre.splitlines():
        for s in line.split(";"):
            s = " ".join(s.split())
            if not s:
                continue
            if s.startswith(".pushsection"):
                in_note = True
            if in_note:
                if s == ".popsection":
                    in_note = False
                continue
            if not DROP.match(s):
                stmts.append(s)

    rets = [i for i, s in enumerate(stmts) if s == "ret"]
    if len(rets) != 3 or rets[-1] != len(stmts) - 1:
        sys.exit(f"expected three ret (function, montjadd, montjdouble), the last one last; found {len(rets)}")
    stmts[rets[0]] = "b 9f"

    defined_at = {}
    for i, s in enumerate(stmts):
        if s.endswith(":") and s[:-1] in LABELS:
            defined_at[s[:-1]] = i
    if set(defined_at) != set(LABELS):
        sys.exit(f"labels found {sorted(defined_at)}, expected {sorted(LABELS)}")
    # The function body ends at its `b 9f`; the subroutines follow it.
    if not (defined_at["Lp256_montjscalarmul_mainloop"] < rets[0]
            < defined_at["Lp256_montjscalarmul_p256_montjadd"]
            < defined_at["Lp256_montjscalarmul_p256_montjdouble"]):
        sys.exit("unexpected layout: main loop, function return, montjadd, montjdouble")
    out = []
    for i, s in enumerate(stmts):
        if s.endswith(":") and s[:-1] in LABELS:
            out.append(LABELS[s[:-1]] + ":")
            continue
        for name, num in LABELS.items():
            if re.search(re.escape(name) + r"\b", s):
                s = re.sub(re.escape(name) + r"\b", num + ("b" if defined_at[name] < i else "f"), s)
        if s.startswith("bl ") and s not in ("bl 2f", "bl 3f"):
            sys.exit(f"unexpected call: {s}")
        if re.search(r"p256_|\bx18\b|\bw18\b|adrp|\badr\b|^\.", s):
            sys.exit(f"unexpected token left in: {s}")
        out.append(s)

    body = ["stp x0, x1, [sp, #-32]!", "str x2, [sp, #16]"] + out + ["9:", "ldr x2, [sp, #16]", "ldp x0, x1, [sp], #32"]

    w = sys.stdout.write
    w("// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.\n")
    w("// SPDX-License-Identifier: MIT-0\n")
    w("//\n")
    w("// GENERATED by tools/port_s2n_p256_arm64.py — do not edit by hand.\n")
    w("//\n")
    w("// s2n-bignum's aarch64 `p256_montjscalarmul` (https://github.com/awslabs/s2n-bignum,\n")
    w(f"// arm/p256/p256_montjscalarmul.S at commit {COMMIT},\n")
    w(f"// sha256 {SHA256}), offered under\n")
    w("// `Apache-2.0 OR ISC OR MIT-0` and taken here under MIT-0, which places no\n")
    w("// condition on source or binaries. The instructions are s2n-bignum's, in\n")
    w("// their order; the port only expands macros, drops function-level\n")
    w("// directives, turns the function's own `ret` into a jump past its two local\n")
    w("// subroutines, renumbers the three local labels and wraps the body (x0..x2\n")
    w("// saved) — see the generator's docstring and NOTICE.\n")
    w("//\n")
    w("// Contract: x0 = 12-word result, x1 = 4-word scalar (any 256-bit value; s2n\n")
    w("// reduces it mod n), x2 = 12-word point; points are Jacobian (x, y, z) with\n")
    w("// each coordinate in the Montgomery domain (2^256·x mod p), 4 little-endian\n")
    w("// words each; z = 0 is the identity, and the result has z = 0 exactly then.\n")
    w("// Clobbers x3..x17, v0..v31, nzcv and memory below sp; every other\n")
    w("// register is restored (x19..x27 and x30 by the routines themselves).\n")
    w("\n")
    w("pub const montjscalarmul =\n")
    for s in body:
        w(f"    \\\\{s}\n")
    w(";\n")


if __name__ == "__main__":
    main()
