#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Somebody to talk to who is not us: matrix-sdk-crypto (tools/sdk) as a chat bot.

    sdk_bot.py <http://127.0.0.1:port> <crypto-oracle> <name> <password>

It goes wherever it is invited, sends "echo: ..." for every message it can read,
and goes along with every verification: it prints the three numbers and says yes.
What it reads and how far the SDK trusts the sender goes to stdout:

    read <trust> <text>        compare <n> <n> <n>        verified <user>
"""

import json
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE, ORACLE, NAME, PASSWORD = sys.argv[1:5]
V3 = "/_matrix/client/v3/"

child = subprocess.Popen([ORACLE], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
token = None
me = None


def sdk(op, **more):
    child.stdin.write(json.dumps({"op": op, "m": "bot", **more}).encode() + b"\n")
    child.stdin.flush()
    answer = json.loads(child.stdout.readline())
    if "error" in answer:
        raise RuntimeError(f"the SDK refuses {op}: {answer['error']}")
    return answer["ok"]


def ask(method, path, body=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    r = urllib.request.Request(BASE + V3 + path, method=method, headers=headers,
                               data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(r, timeout=60) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {path}: {e.code} {e.read().decode()}") from None


def quote(text):
    return urllib.parse.quote(text, safe="")


def post(kind, txn, body, room=None):
    if kind == "to_device":
        return ask("PUT", f"sendToDevice/{body['event_type']}/{txn}", {"messages": body["messages"]})
    if kind == "room_message":
        room = body.get("room_id", room)
        content = sdk("encrypt", room=room, type=body["type"], content=body["content"])
        return ask("PUT", f"rooms/{quote(room)}/send/m.room.encrypted/{txn}", content)
    return ask("POST", {"keys_upload": "keys/upload", "keys_query": "keys/query", "keys_claim": "keys/claim",
                        "signatures": "keys/signatures/upload"}[kind], body)


def send(r, room=None):
    answer = post(r["kind"], r.get("id") or "none", r["body"], room)
    if r.get("id"):
        sdk("sent", id=r["id"], kind=r["kind"], response=answer)


def pump():
    while out := sdk("outgoing"):
        for r in out:
            send(r)


def meet(room):
    """The SDK has to know whose devices to follow, as early as a client learns it."""
    users = list(ask("GET", f"rooms/{quote(room)}/joined_members")["joined"])
    sdk("track", users=users)
    pump()
    return users


def share(room):
    users = meet(room)
    if missing := sdk("missing_sessions", users=users):
        send(missing)
    for r in sdk("share", room=room, users=users, strategy="all"):
        send(r)


def verification(user, act, flow, room):
    """Some steps are not possible at a moment; the next event tries again."""
    for r in sdk("verification", user=user, id=flow, act=act):
        send(r, room)


login = ask("POST", "login", {"type": "m.login.password", "identifier": {"type": "m.id.user", "user": NAME},
                              "password": PASSWORD, "initial_device_display_name": "sdk bot"})
token, me = login["access_token"], login["user_id"]
sdk("new", user=me, device=login["device_id"], gossip=True)
pump()
identity = sdk("bootstrap", reset=False)
if identity["keys_upload"]:
    send(identity["keys_upload"])
ask("POST", "keys/device_signing/upload", {**identity["signing_keys"], "auth": {
    "type": "m.login.password", "identifier": {"type": "m.id.user", "user": me}, "password": PASSWORD}})
post("signatures", "", identity["signatures"])
print(f"ready {me} {login['device_id']}", flush=True)

flows = {}  # id -> [user, room, last step]
since, count = None, 0
while True:
    news = ask("GET", "sync?timeout=10000" + (f"&since={quote(since)}" if since else ""))
    since = news["next_batch"]
    sdk("sync", to_device=news.get("to_device", {}).get("events", []), require="untrusted",
        device_lists={"changed": [], "left": [], **news.get("device_lists", {})},
        counts=news.get("device_one_time_keys_count", {}), fallback=news.get("device_unused_fallback_key_types", []))
    pump()
    for room in news.get("rooms", {}).get("invite", {}):
        ask("POST", f"join/{quote(room)}", {})
        meet(room)
    for room, r in news.get("rooms", {}).get("join", {}).items():
        for e in r.get("timeline", {}).get("events", []):
            if e["type"] != "m.room.encrypted":
                continue
            try:
                plain = sdk("decrypt", room=room, event={**e, "room_id": room}, require="untrusted")
            except RuntimeError as err:
                print(f"unreadable {err}", flush=True)
                continue
            event = plain["event"]
            content = event["content"]
            request = content.get("msgtype") == "m.key.verification.request"
            if request or event["type"].startswith("m.key.verification."):
                share(room)  # before the SDK answers it
                sdk("room_event", event=event)
                if request and e["sender"] != me:
                    flows[e["event_id"]] = [e["sender"], room, None]
            elif e["sender"] != me and event["type"] == "m.room.message":
                state = plain["state"]
                trust = state if isinstance(state, str) else json.dumps(state, separators=(",", ":"))
                print(f"read {trust} {content['body']}", flush=True)
                share(room)
                count += 1
                post("room_message", f"echo{count}", {"type": "m.room.message", "content": {
                    "msgtype": "m.text", "body": "echo: " + content["body"]}}, room)
    for flow, it in list(flows.items()):
        user, room, last = it
        state = sdk("verification_state", user=user, id=flow)
        if state["request"] == "requested":
            verification(user, "accept", flow, room)
        elif state["cancelled"]:
            print(f"cancelled {state['cancelled']['code']}", flush=True)
            del flows[flow]
        elif state["done"]:
            print(f"verified {user}", flush=True)
            del flows[flow]
        elif state["decimals"] and last != "confirm":
            print("compare", *state["decimals"], flush=True)
            verification(user, "confirm", flow, room)
            it[2] = "confirm"
        elif state["we_started"] is False and last is None:
            verification(user, "accept_sas", flow, room)
            it[2] = "accept_sas"
        pump()
