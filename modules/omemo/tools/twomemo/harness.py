# SPDX-License-Identifier: MIT
"""One side of an OMEMO 2 conversation, played by python-twomemo 2.1.0 (the oracle of the `omemo`
module).  Usage: harness.py <stage> <scenario-dir>; run it offline through stage.sh.

Direction A (twomemo = Alice, Zig = Bob):  a1  a3  a5
Direction B (twomemo = Bob, Zig = Alice):  b0  b2  b4
Eviction C (twomemo sends, Zig receives):  c1 (= a1)  c3        (Zig stages 0, 2, 4)
Eviction D (Zig sends, twomemo receives):  d0 (= b0)  d2 (= b2)  d4   (Zig stages 1, 3)

The files <N>_zig.json / <N>_voz.json in the scenario directory are the conversation's fixtures;
voz_state.json is twomemo's own storage between stages.  Messages are
{kex: bool, key: base64 of the OMEMOKeyExchange / OMEMOAuthenticatedMessage, payload: base64 or null
(an empty OMEMO message), pt: the expected plaintext or null} and `order` is the delivery order.

Nothing here touches the network or anything outside the scenario directory."""

import asyncio
import base64
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import x3dh
from omemo.session import Initiation
from omemo.storage import Just, Maybe, Nothing, Storage
from twomemo.twomemo import (
    BundleImpl,
    ContentImpl,
    EncryptedKeyMaterialImpl,
    KeyExchangeImpl,
    PlainKeyMaterialImpl,
    Twomemo,
)

ALICE = ("alice@example.org", 2222)
BOB = ("bob@example.org", 1111)


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def unb64(s: str) -> bytes:
    return base64.b64decode(s)


class FileStorage(Storage):
    def __init__(self, path: Path) -> None:
        super().__init__(disable_cache=True)
        self.path = path
        self.data: Dict[str, Any] = json.loads(path.read_text()) if path.exists() else {}

    async def _load(self, key: str) -> Maybe[Any]:
        return Just(self.data[key]) if key in self.data else Nothing()

    async def _store(self, key: str, value: Any) -> None:
        self.data[key] = value
        self.path.write_text(json.dumps(self.data, indent=1, sort_keys=True) + "\n")

    async def _delete(self, key: str) -> None:
        self.data.pop(key, None)
        self.path.write_text(json.dumps(self.data, indent=1, sort_keys=True) + "\n")


def read(d: Path, name: str) -> Dict[str, Any]:
    return json.loads((d / name).read_text())


def write(d: Path, name: str, doc: Dict[str, Any]) -> None:
    (d / name).write_text(json.dumps(doc, indent=2) + "\n")


async def send(backend: Twomemo, session: Any, pt: Optional[str], who: Any) -> Dict[str, Any]:
    """Encrypt `pt` (None: an empty OMEMO message) for the session's device."""
    if pt is None:
        content, pkm = await backend.encrypt_empty()
    else:
        content, pkm = await backend.encrypt_plaintext(pt.encode("utf-8"))
    ekm = await backend.encrypt_key_material(session, pkm)
    return frame(session, ekm, content, pt)


def frame(session: Any, ekm: EncryptedKeyMaterialImpl, content: ContentImpl, pt: Optional[str]) -> Dict[str, Any]:
    kex = session.initiation is Initiation.ACTIVE and not session.confirmed
    key = session.key_exchange.serialize(ekm.serialize()) if kex else ekm.serialize()
    return {
        "kex": kex,
        "key": b64(key),
        "payload": None if content.empty else b64(content.ciphertext),
        "pt": pt,
    }


async def receive(backend: Twomemo, session: Any, msg: Dict[str, Any], who: Any) -> Any:
    """Decrypt `msg` (building the session from a key exchange when there is none) and check the
    plaintext; returns the session."""
    key = unb64(msg["key"])
    if msg["kex"]:
        kx, am = KeyExchangeImpl.parse(key)
        ekm = EncryptedKeyMaterialImpl.parse(am, *who)
        if session is None or not session.key_exchange.builds_same_session(kx):
            session, pkm = await backend.build_session_passive(*who, kx, ekm)
            await backend.hide_pre_key(session)
        else:
            pkm = await backend.decrypt_key_material(session, ekm)
    else:
        assert session is not None, "a plain message without a session"
        pkm = await backend.decrypt_key_material(session, EncryptedKeyMaterialImpl.parse(key, *who))
    if msg.get("payload") is None:
        assert msg.get("pt") is None and pkm.key == b"\x00" * 32, "empty message"
    else:
        got = await backend.decrypt_plaintext(ContentImpl(unb64(msg.get("payload"))), pkm)
        assert got.decode("utf-8") == msg.get("pt"), f"plaintext differs: {got!r} != {msg['pt']!r}"
    await backend.store_session(session)
    return session


async def receive_all(backend: Twomemo, session: Any, doc: Dict[str, Any], who: Any) -> Any:
    for i in doc["order"]:
        session = await receive(backend, session, doc["msgs"][i], who)
    return session


# Skipped-key eviction past 1000 stored keys (scenarios c and d).  The sender makes EVICT_LAST + 1
# messages k = 0..EVICT_LAST of ONE sending chain and keeps only the EVICT_SEL ones; the receiver gets
# them in the order EVICT_ORDER.  Model (both implementations have max_skip = max_skip_store = 1000,
# FIFO eviction): k=900 skips 0..899 (900 stored); k=1800 skips 901..1799 (899 more: 1799 stored, the
# 799 oldest = k 0..798 are evicted, 1000 stay: 799..899 and 901..1799).  So k=0 and k=798 must FAIL,
# k=799, 899, 901, 1799 must be accepted, and k=900 (already consumed) must fail as a duplicate.
EVICT_LAST = 1800
EVICT_SEL = [900, 1800, 0, 798, 799, 899, 901, 1799]
EVICT_ORDER = [0, 1, 2, 3, 4, 5, 6, 7, 0]
EVICT_FAIL = [False, False, True, True, False, False, False, False, True]


async def evict_flood(backend: Twomemo, session: Any, who: Any) -> Dict[str, Any]:
    keep: Dict[int, Dict[str, Any]] = {}
    for k in range(EVICT_LAST + 1):
        m = await send(backend, session, f"k{k}", who)
        if k in EVICT_SEL:
            keep[k] = m
    return {"msgs": [keep[k] for k in EVICT_SEL], "order": EVICT_ORDER, "fail": EVICT_FAIL}


async def receive_expect(backend: Twomemo, session: Any, doc: Dict[str, Any], who: Any) -> Any:
    """Deliver doc["order"], where doc["fail"][i] says whether that delivery MUST be refused."""
    assert len(doc["fail"]) == len(doc["order"])
    for i, must_fail in zip(doc["order"], doc["fail"]):
        try:
            session = await receive(backend, session, doc["msgs"][i], who)
        except AssertionError:
            raise
        except Exception as e:  # the oracle's refusal of an evicted / consumed key
            assert must_fail, f"message {i} refused unexpectedly: {type(e).__name__}: {e}"
            print(f"  refused as expected: msgs[{i}] ({type(e).__name__})")
        else:
            assert not must_fail, f"message {i} was accepted but its key must have been evicted"
    return session


async def stage_c3(d: Path) -> None:
    """twomemo Alice (confirmed by Zig Bob's answer) sends 1801 messages of one chain; keeps 8."""
    z2 = read(d, "2_zig.json")
    backend = Twomemo(FileStorage(d / "voz_state.json"))
    session = await backend.load_session(*BOB)
    session = await receive_all(backend, session, z2, BOB)
    assert session.confirmed
    doc = await evict_flood(backend, session, BOB)
    assert not any(m["kex"] for m in doc["msgs"])
    await backend.store_session(session)
    write(d, "3_voz.json", doc)


async def stage_d4(d: Path) -> None:
    """twomemo Bob receives Zig Alice's eviction round and must refuse exactly the evicted keys."""
    z3 = read(d, "3_zig.json")
    backend = Twomemo(FileStorage(d / "voz_state.json"))
    session = await backend.load_session(*ALICE)
    await receive_expect(backend, session, z3, ALICE)


def bundle_json(bundle: BundleImpl) -> Dict[str, Any]:
    b = bundle.bundle
    ids = bundle.pre_key_ids
    return {
        "ik": b64(b.identity_key),
        "spk": {"id": bundle.signed_pre_key_id, "key": b64(b.signed_pre_key)},
        "spks": b64(b.signed_pre_key_sig),
        "prekeys": [{"id": ids[k], "key": b64(k)} for k in sorted(b.pre_keys, key=lambda k: ids[k])],
    }


def bundle_from_json(j: Dict[str, Any], who: Any) -> BundleImpl:
    keys = {unb64(p["key"]): p["id"] for p in j["prekeys"]}
    xb = x3dh.Bundle(unb64(j["ik"]), unb64(j["spk"]["key"]), unb64(j["spks"]), frozenset(keys))
    return BundleImpl(*who, xb, j["spk"]["id"], keys)


async def stage_a1(d: Path) -> None:
    """twomemo Alice builds a session to Zig Bob's bundle; sends three key exchanges."""
    zig0 = read(d, "0_zig.json")
    storage = FileStorage(d / "voz_state.json")
    backend = Twomemo(storage)
    bundle = bundle_from_json(zig0["bundle"], BOB)
    assert x3dh.BaseState  # (imports are live)
    texts = ["alpha: voz first key exchange", "beta: second", "gamma: third"]
    content, pkm = await backend.encrypt_plaintext(texts[0].encode())
    session, ekm = await backend.build_session_active(*BOB, bundle, pkm)
    msgs = [frame(session, ekm, content, texts[0])]
    for t in texts[1:]:
        msgs.append(await send(backend, session, t, BOB))
    await backend.store_session(session)
    kx, _ = KeyExchangeImpl.parse(unb64(msgs[0]["key"]))
    write(d, "1_voz.json", {
        "alice_ik": b64(session.key_exchange.header.identity_key),
        "pk_id": kx.pre_key_id,
        "msgs": msgs,
        "order": [2, 0, 1],
    })


async def stage_a3(d: Path) -> None:
    """twomemo Alice decrypts Zig Bob's replies (empty message first), then sends three normal messages."""
    z2 = read(d, "2_zig.json")
    backend = Twomemo(FileStorage(d / "voz_state.json"))
    session = await backend.load_session(*BOB)
    session = await receive_all(backend, session, z2, BOB)
    assert session.confirmed
    texts = ["delta: voz, now normal", "epsilon", "zeta"]
    msgs = [await send(backend, session, t, BOB) for t in texts]
    assert not any(m["kex"] for m in msgs)
    await backend.store_session(session)
    write(d, "3_voz.json", {"msgs": msgs, "order": [2, 0, 1]})


async def stage_a5(d: Path) -> None:
    z4 = read(d, "4_zig.json")
    backend = Twomemo(FileStorage(d / "voz_state.json"))
    session = await backend.load_session(*BOB)
    await receive_all(backend, session, z4, BOB)


async def stage_b0(d: Path) -> None:
    """twomemo Bob makes his device and publishes a bundle with 30 prekeys."""
    backend = Twomemo(FileStorage(d / "voz_state.json"))
    await backend.generate_pre_keys(30)
    bundle = await backend.get_bundle(*BOB)
    write(d, "0_voz.json", {"bundle": bundle_json(bundle)})


async def stage_b2(d: Path) -> None:
    """twomemo Bob builds the session from Zig Alice's first (reordered) key exchange, decrypts the
    rest and answers: an empty message, then two normal ones."""
    z1 = read(d, "1_zig.json")
    backend = Twomemo(FileStorage(d / "voz_state.json"))
    session = await receive_all(backend, None, z1, ALICE)
    assert session is not None
    msgs = [await send(backend, session, None, ALICE)]
    for t in ["eta: voz answers (after the empty one)", "theta"]:
        msgs.append(await send(backend, session, t, ALICE))
    await backend.store_session(session)
    write(d, "2_voz.json", {"msgs": msgs, "order": [1, 0, 2]})


async def stage_b4(d: Path) -> None:
    z3 = read(d, "3_zig.json")
    backend = Twomemo(FileStorage(d / "voz_state.json"))
    session = await backend.load_session(*ALICE)
    session = await receive_all(backend, session, z3, ALICE)
    msg = await send(backend, session, "iota: voz final", ALICE)
    await backend.store_session(session)
    write(d, "4_voz.json", {"msgs": [msg], "order": [0]})


STAGES = {
    "a1": stage_a1, "a3": stage_a3, "a5": stage_a5, "b0": stage_b0, "b2": stage_b2, "b4": stage_b4,
    "c1": stage_a1, "c3": stage_c3, "d0": stage_b0, "d2": stage_b2, "d4": stage_d4,
}


def main() -> None:
    stage, directory = sys.argv[1], Path(sys.argv[2])
    asyncio.run(STAGES[stage](directory))
    print(f"harness {stage}: ok")


main()
