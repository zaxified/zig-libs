#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Asks veraPDF (the reference PDF/A validator, run as a foreign program) whether
the example's PDF/A-3b document conforms, and that it is not asked a question it
cannot refuse: the same document without PDF/A, and the PDF/A one with a byte
changed in the attachment's relationship key or the XMP's conformance level, must fail.

    python3 modules/pdfwrite/tools/verapdf_check.py <example binary> <font.ttf> <srgb.icc> <verapdf>

The binary is the module's example; `<verapdf>` its command line program
(https://verapdf.org, GPLv3/MPLv2: not part of this repository). Exit status 0:
every claim holds.
"""
import os
import re
import subprocess
import sys
import tempfile

example, font, icc, verapdf = sys.argv[1:5]
failed = []


def claim(what, ok, got=""):
    print("ok  " if ok else "FAIL", what)
    if not ok:
        failed.append(what)
        print("     " + str(got)[:1500])


def validate(path):
    r = subprocess.run([verapdf, "--flavour", "3b", "--format", "xml", path], capture_output=True)
    out = r.stdout.decode("utf-8", "replace")
    m = re.search(r'<validationReport [^>]*profileName="([^"]*)"[^>]*isCompliant="(true|false)"', out)
    failures = re.findall(r'<rule specification="([^"]*)" clause="([^"]*)" testNumber="(\d+)"', out)
    return (m.group(1), m.group(2) == "true", failures) if m else (None, None, out + r.stderr.decode())


with tempfile.TemporaryDirectory() as tmp:
    pdfa = os.path.join(tmp, "a.pdf")
    plain = os.path.join(tmp, "p.pdf")
    subprocess.run([example, font, pdfa, icc], check=True)
    subprocess.run([example, font, plain], check=True)
    data = open(pdfa, "rb").read()
    print(len(data), "bytes")

    profile, ok, fails = validate(pdfa)
    claim("veraPDF: PDF/A-3B profile, compliant", profile is not None and "3b" in profile.lower() and ok, (profile, fails))
    claim("the gradients are in the file (shading types 2 and 3, DeviceRGB)", b"/ShadingType 2" in data and b"/ShadingType 3" in data and b"/ColorSpace /DeviceRGB" in data)
    claim("the attachment is in the file", b"/AFRelationship /Data" in data and b"/Subtype /text#2Fxml" in data)

    _, ok, fails = validate(plain)
    claim("the same document without PDF/A is not compliant", ok is False and len(fails) > 0, fails)

    for what, old, new in [
        ("an attached file without AFRelationship", b"/AFRelationship /Data", b"/AFRelationxhip /Data"),
        ("a conformance level that is none", b"<pdfaid:conformance>B<", b"<pdfaid:conformance>X<"),
        ("a part of PDF/A that the file is not", b"<pdfaid:part>3<", b"<pdfaid:part>2<"),
    ]:
        assert data.count(old) == 1, what
        bad = os.path.join(tmp, "bad.pdf")
        open(bad, "wb").write(data.replace(old, new))  # same length: the table of objects holds
        _, ok, fails = validate(bad)
        claim("veraPDF refuses " + what, ok is False and len(fails) > 0, fails)

sys.exit(1 if failed else 0)
