# SPDX-License-Identifier: MIT
"""XML oracle for `omemo.stanza`: python-twomemo's `etree.py` (MIT) serializes / parses the three
XEP-0384 payloads.  `etree.py` needs the optional `xmlschema` package (not in the pinned set), so a
no-op stand-in is installed first: NO schema validation happens here; the parse side is
python-twomemo's own extraction code, the schema check is replaced by the Zig side's refusals.

  xml_oracle.py gen   <fixture-root> <out-dir>   write devices.xml bundle.xml message.xml expected.json
                                                 (built from the committed scenario-a fixtures)
  xml_oracle.py check <dir>                      parse <dir>/{devices,bundle,message}.xml (written by
                                                 the Zig side) and compare with <dir>/expected.json
Run from the repo root through the venv: `unshare -rn .zig-cache/twomemo-venv/bin/python -I <this> ...`
(stage.sh-style; nothing here touches the network).
"""
import base64
import json
import sys
import types
import xml.etree.ElementTree as ET
from pathlib import Path

stub = types.ModuleType("xmlschema")


class _Schema:
    def __init__(self, *_a, **_k):
        pass

    def validate(self, *_a, **_k):
        pass


stub.XMLSchema = _Schema
sys.modules["xmlschema"] = stub

import x3dh  # noqa: E402
from omemo import SignedLabel  # noqa: E402
from omemo.message import Message  # noqa: E402
from twomemo import etree  # noqa: E402
from twomemo.twomemo import BundleImpl, ContentImpl, EncryptedKeyMaterialImpl, KeyExchangeImpl  # noqa: E402

JID_A = "juliet@capulet.lit"
JID_B = "romeo@montague.lit"


def b64(b):
    return base64.b64encode(b).decode("ascii")


def unb64(s):
    return base64.b64decode(s)


def norm_bundle(b):
    return {
        "ik": b64(b.bundle.identity_key),
        "spk_id": b.signed_pre_key_id,
        "spk": b64(b.bundle.signed_pre_key),
        "spks": b64(b.bundle.signed_pre_key_sig),
        "prekeys": [{"id": i, "key": k} for i, k in sorted((b.pre_key_ids[k], b64(k)) for k in b.bundle.pre_keys)],
    }


def norm_devices(d):
    return [{"id": i, "label": None if v is None else v.label, "labelsig": None if v is None else b64(v.signature)}
            for i, v in sorted(d.items())]


def key_bytes(ekm, kx):
    am = ekm.serialize()
    return am if kx is None else kx.serialize(am)


def norm_message(m):
    keys = sorted(([k.bare_jid, k.device_id, kx is not None, b64(key_bytes(k, kx))] for k, kx in m.keys))
    return {
        "sid": m.device_id,
        "keys": [{"jid": j, "rid": r, "kex": x, "key": b} for j, r, x, b in keys],
        "payload": None if m.content.empty else b64(m.content.ciphertext),
    }


def gen(fx, out):
    fx, out = Path(fx), Path(out)
    out.mkdir(parents=True, exist_ok=True)
    a0 = json.loads((fx / "a/0_zig.json").read_text())["bundle"]
    pks = [unb64(p["key"]) for p in a0["prekeys"]]
    bundle = BundleImpl(
        JID_A, 31415,
        x3dh.Bundle(unb64(a0["ik"]), unb64(a0["spk"]["key"]), unb64(a0["spks"]), frozenset(pks)),
        a0["spk"]["id"], {unb64(p["key"]): p["id"] for p in a0["prekeys"]},
    )
    devices = {
        12345: SignedLabel("Gajim on <Ubuntu> & \"Linux\"", bytes(range(64))),
        4223: None,
        31415: SignedLabel("Gajim on Android", bytes(range(64, 128))),
    }
    kex_msg = json.loads((fx / "a/1_voz.json").read_text())["msgs"][0]
    plain_msg = json.loads((fx / "a/3_voz.json").read_text())["msgs"][0]
    keys = []
    for jid, rid, m in ((JID_A, 31415, kex_msg), (JID_A, 12321, plain_msg), (JID_B, 1337, plain_msg)):
        raw = unb64(m["key"])
        if m["kex"]:
            kx, am = KeyExchangeImpl.parse(raw)
        else:
            kx, am = None, raw
        keys.append((EncryptedKeyMaterialImpl.parse(am, jid, rid), kx))
    msg = Message(etree.NAMESPACE if hasattr(etree, "NAMESPACE") else "urn:xmpp:omemo:2", JID_B, 27183,
                  ContentImpl(unb64(kex_msg["payload"])), frozenset(keys))
    (out / "devices.xml").write_bytes(ET.tostring(etree.serialize_device_list(devices)))
    (out / "bundle.xml").write_bytes(ET.tostring(etree.serialize_bundle(bundle)))
    (out / "message.xml").write_bytes(ET.tostring(etree.serialize_message(msg)))
    exp = {"devices": norm_devices(devices), "bundle": norm_bundle(bundle), "message": norm_message(msg)}
    (out / "expected.json").write_text(json.dumps(exp, indent=1, sort_keys=True) + "\n")
    print("gen ok", out)


def check(d):
    d = Path(d)
    exp = json.loads((d / "expected.json").read_text())
    got = {
        "devices": norm_devices(etree.parse_device_list(ET.fromstring((d / "devices.xml").read_bytes()))),
        "bundle": norm_bundle(etree.parse_bundle(ET.fromstring((d / "bundle.xml").read_bytes()), JID_A, 31415)),
        "message": norm_message(etree.parse_message(ET.fromstring((d / "message.xml").read_bytes()), JID_B)),
    }
    got = json.loads(json.dumps(got))
    bad = [k for k in exp if exp[k] != got[k]]
    for k in exp:
        print(k, "MISMATCH" if k in bad else "ok")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if sys.argv[1] == "gen":
        gen(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "check":
        check(sys.argv[2])
    else:
        sys.exit("usage: see docstring")
