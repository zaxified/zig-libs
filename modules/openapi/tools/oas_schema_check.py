#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Validate documents this module writes against the OpenAPI Initiative's own
JSON Schemas of OpenAPI 3.1 and 3.2 (openapi-spec-validator does not read 3.2).

    python3 -I oas_schema_check.py [DOCUMENT.json ...]

With no argument the committed documents under `src/testdata/`, which tests
hold equal to the generator's output. A document's `openapi` field chooses the
schema. The schemas (Apache-2.0, OpenAPI Initiative) are downloaded, checked
against their hashes and not kept, unless ZIGLIBS_OAS31_SCHEMA /
ZIGLIBS_OAS32_SCHEMA name a copy. They do not check Schema Objects (their own
description says so), so every `schema`, `itemSchema`, `contentSchema` and named
schema is also held to the JSON Schema 2020-12 meta-schema, and the event schema of the
committed streams document judges the events of EVENTS below. Needs python3
with `jsonschema` (4.19 or later).
"""
import hashlib
import json
import os
import sys
import urllib.request

SCHEMAS = {
    '3.1': ('https://spec.openapis.org/oas/3.1/schema/2025-09-15', 'd0a3955182364c7b5fdebfd0583ecad259a870b4a2fe86a1b0fe8785f8224fed'),
    '3.2': ('https://spec.openapis.org/oas/3.2/schema/2025-09-17', '0c9d74bf25f9b9388b2d81e421ef60fdefa9feffa94898dadfc501b342b3bfcc'),
}
TESTDATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'testdata')
STREAMS = 'oas32_streams.json'
GOLDEN = ['oas32_document.json', STREAMS, 'oas31_streams.json']

# Parsed events, and whether `/events` of the streams document describes them.
EVENTS = [
    ({'data': 'plain'}, True),  # no `event:` field: the name is `message`
    ({'event': 'message', 'data': 'plain'}, True),
    ({'event': 'tick', 'data': '{"n":1}', 'id': '7', 'retry': 5}, True),
    ({'event': 'entry', 'data': '{}'}, True),
    ({'event': 'other', 'data': 'x'}, False),
    ({'event': 'tick'}, False),  # no data: never dispatched
    ({'event': 'tick', 'data': {'n': 1}}, False),  # data is a string
    ({'event': 'tick', 'data': '{}', 'retry': -1}, False),
    ({'event': 'tick', 'data': '{}', 'id': 7}, False),
]


def schema_bytes(version):
    url, sha256 = SCHEMAS[version]
    path = os.environ.get('ZIGLIBS_OAS%s_SCHEMA' % version.replace('.', ''))
    if path:
        with open(path, 'rb') as f:
            data = f.read()
    else:
        with urllib.request.urlopen(url, timeout=60) as r:
            data = r.read()
    if hashlib.sha256(data).hexdigest() != sha256:
        sys.exit(f'the {version} schema does not have the pinned hash')
    return data


def schema_objects(v, path='$'):
    """Every value under a `schema`, `itemSchema` or `contentSchema` key, and
    the named ones of `components.schemas`."""
    if isinstance(v, dict):
        if path == '$.components':
            for name, child in v.get('schemas', {}).items():
                yield f'{path}.schemas.{name}', child
        for k, child in v.items():
            if k in ('schema', 'itemSchema', 'contentSchema'):
                yield f'{path}.{k}', child
            yield from schema_objects(child, f'{path}.{k}')
    elif isinstance(v, list):
        for i, child in enumerate(v):
            yield from schema_objects(child, f'{path}[{i}]')


def check_events(doc, Validator):
    content = doc['paths']['/events']['get']['responses']['200']['content']
    validator = Validator(content['text/event-stream']['itemSchema'])
    for event, want in EVENTS:
        if validator.is_valid(event) != want:
            yield f'event {json.dumps(event)}: expected {"accepted" if want else "refused"}'


def main():
    from jsonschema import Draft202012Validator as Validator

    docs = sys.argv[1:] or [os.path.join(TESTDATA, name) for name in GOLDEN]
    validators = {}
    bad = 0
    for path in docs:
        with open(path, encoding='utf-8') as f:
            doc = json.load(f)
        version = doc['openapi'][:3]
        if version not in validators:
            validators[version] = Validator(json.loads(schema_bytes(version)))
        errors = [f'{e.json_path}: {e.message}' for e in validators[version].iter_errors(doc)]
        meta = Validator(Validator.META_SCHEMA)
        for at, schema in schema_objects(doc):
            errors += [f'{at}: {e.message}' for e in meta.iter_errors(schema)]
        if not sys.argv[1:] and os.path.basename(path) == STREAMS:
            errors += check_events(doc, Validator)
        for e in errors:
            print(f'{path}: {e}')
        print(f'{os.path.basename(path)} ({version}): {"REFUSED" if errors else "OK"}')
        bad += bool(errors)
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
