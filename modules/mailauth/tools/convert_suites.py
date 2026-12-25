#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Makes src/testdata/spf_suite.json and arc_suite.json from the YAML files of two test suites.

  python3 -I convert_suites.py spf rfc7208-tests.yml > ../src/testdata/spf_suite.json
  python3 -I convert_suites.py arc arc-draft-validation-tests.yml arc-draft-sign-tests.yml \\
      > ../src/testdata/arc_suite.json

SPF: the file is https://raw.githubusercontent.com/sdgathman/pyspf/master/test/rfc7208-tests.yml
(release 2014.04). Kept are name, helo, host, mailfrom, result, explanation and the zone; what the
suite leaves to its driver is done here: a name with SPF records and no TXT record gets TXT
records of the same text, `TXT: NONE` stops that, and `TIMEOUT` holds for the types not listed.

ARC: tests/ of https://github.com/ValiMail/arc_test_suite. Kept are name, message and the expected
status (null where the suite leaves it open). A signing case becomes a message to validate: the
three fields the suite expects go above its message, in the form its README gives them.
Needs PyYAML.
"""
import json
import re
import sys

import yaml


def strings(v):
    return v if isinstance(v, list) else [v]


def spf(path):
    out = []
    for doc in yaml.safe_load_all(open(path, encoding="utf-8")):
        zone = {}
        for name, entries in doc["zonedata"].items():
            records, timeout = [], False
            for e in entries:
                if e == "TIMEOUT":
                    timeout = True
                    continue
                ((kind, value),) = e.items()
                records.append((kind, value))
            has_txt = any(k == "TXT" for k, _ in records)
            rows = []
            for kind, value in records:
                if kind == "SPF":
                    if not has_txt:
                        rows.append({"type": "txt", "strings": strings(value)})
                elif kind == "TXT":
                    if value != "NONE":
                        rows.append({"type": "txt", "strings": strings(value)})
                elif kind == "MX":
                    rows.append({"type": "mx", "strings": [value[1]]})
                else:
                    rows.append({"type": kind.lower(), "strings": [value]})
            zone[name.lower()] = {"records": rows, "timeout": timeout}
        tests = []
        for name, t in doc["tests"].items():
            tests.append(
                {
                    "name": name,
                    "helo": t["helo"],
                    "host": t["host"],
                    "mailfrom": t["mailfrom"],
                    "result": strings(t["result"]),
                    "explanation": t.get("explanation"),
                }
            )
        out.append(
            {
                "description": doc["description"],
                "tests": tests,
                "zone": [{"name": n, **z} for n, z in zone.items()],
            }
        )
    return out


def arc(validation, signing):
    out = []
    for path in (validation, signing):
        for doc in yaml.safe_load_all(open(path, encoding="utf-8")):
            tests = []
            for name, t in doc["tests"].items():
                message, cv = t["message"], (str(t.get("cv") or "")).lower() or None
                if "AS" in t:
                    if not t["AS"]:
                        continue  # nothing is to be added; src/arc_test.zig has that case
                    # no white space in a tag, one space after each semicolon
                    seal, ams = ("; ".join(re.sub(r"\s+", "", x) for x in t[k].split(";")) for k in ("AS", "AMS"))
                    aar = re.sub(r"\s+", " ", t["AAR"]).strip()
                    message = f"ARC-Seal: {seal}\nARC-Message-Signature: {ams}\nARC-Authentication-Results: {aar}\n{message}"
                    cv = "fail" if "cv=fail" in seal else "pass"
                tests.append({"name": name, "message": message, "cv": cv})
            keys = [{"name": n, "text": re.sub(r"\s*\n\s*", "", v)} for n, v in (doc.get("txt-records") or {}).items()]
            out.append({"description": doc["description"], "keys": keys, "tests": tests})
    return out


def main():
    data = {"spf": spf, "arc": arc}[sys.argv[1]](*sys.argv[2:])
    # one scenario a line keeps the diff of a new release readable
    print("[")
    print(",\n".join(json.dumps(d, ensure_ascii=True, separators=(",", ":")) for d in data))
    print("]")


main()
