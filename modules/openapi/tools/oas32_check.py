#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Validate a document this module writes against the OpenAPI Initiative's own
JSON Schema for OpenAPI 3.2 (openapi-spec-validator does not read 3.2).

    python3 -I oas32_check.py [DOCUMENT.json ...]

With no argument the committed `src/testdata/oas32_document.json`, which a test
holds equal to the generator's output. The schema is downloaded (and checked
against its hash) unless ZIGLIBS_OAS32_SCHEMA names a copy. It does not check
Schema Objects (its own description says so). Needs python3 with `jsonschema`
(4.19 or later).
"""
import hashlib
import json
import os
import sys
import urllib.request

URL = 'https://spec.openapis.org/oas/3.2/schema/2025-09-17'
SHA256 = '0c9d74bf25f9b9388b2d81e421ef60fdefa9feffa94898dadfc501b342b3bfcc'


def schema_bytes():
    path = os.environ.get('ZIGLIBS_OAS32_SCHEMA')
    if path:
        with open(path, 'rb') as f:
            data = f.read()
    else:
        with urllib.request.urlopen(URL, timeout=60) as r:
            data = r.read()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit('the schema does not have the pinned hash')
    return data


def main():
    from jsonschema import Draft202012Validator

    docs = sys.argv[1:] or [os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'testdata', 'oas32_document.json')]
    validator = Draft202012Validator(json.loads(schema_bytes()))
    bad = 0
    for path in docs:
        with open(path, encoding='utf-8') as f:
            errors = list(validator.iter_errors(json.load(f)))
        for e in errors:
            print(f'{path}: {e.json_path}: {e.message}')
        print(f'{path}: {"REFUSED" if errors else "OK"}')
        bad += bool(errors)
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
