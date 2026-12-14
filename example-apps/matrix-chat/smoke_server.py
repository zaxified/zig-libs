#!/usr/bin/env python3
"""A Matrix homeserver for smoke.sh: two accounts, in memory, on 127.0.0.1.

    smoke_server.py PORT_FILE

It answers what matrix-chat asks, as the specification says, and checks nothing
that a client could do wrong. Not a server for anything else.

Everything sent to it is searched for the word the test puts into its messages;
GET /smoke/leaks says where it was found. The point of end-to-end encryption is
that this list stays empty.
"""

import json
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = "localhost"
MARK = b"xyzzy"
PASSWORDS = {f"@{u}:{NAME}": f"pw-{u}-long" for u in ("alice", "bob")}

changed = threading.Condition()
position = 0  # of the last thing that happened; a `next_batch` is one of these
counter = 0
leaks = []
tokens = {}  # access token -> (user, device)
rooms = {}  # id -> [event with "_at"]
to_device = {}  # (user, device) -> [(position, event)]
device_changes = []  # (position, user)
account_data = {}  # (user, type) -> content
devices = {}  # user -> {device: device_keys}
one_time = {}  # (user, device) -> {key id: key}
fallback = {}  # (user, device) -> {key id: key}
fallback_used = set()
cross = {}  # user -> {"master_keys": ..., ...}
backups = {}  # user -> {"version", "algorithm", "auth_data", "rooms"}
doubted = set()
sent = {}  # (token, transaction) -> answer


class Refused(Exception):
    def __init__(self, status, code, message="", **more):
        self.status, self.body = status, {"errcode": code, "error": message or code, **more}


def moved():
    global position
    position += 1
    changed.notify_all()
    return position


def new_id(sign):
    global counter
    counter += 1
    return f"{sign}{counter}"


def state_of(room):
    state = {}
    for e in rooms[room]:
        if "state_key" in e:
            state[e["type"], e["state_key"]] = e
    return state


def membership(room, user):
    e = state_of(room).get(("m.room.member", user))
    return e["content"]["membership"] if e else "leave"


def add(room, sender, kind, content, state_key=None):
    e = {"type": kind, "sender": sender, "content": content, "event_id": new_id("$e"), "room_id": room,
         "origin_server_ts": int(time.time() * 1000)}
    if state_key is not None:
        e["state_key"] = state_key
    e["_at"] = moved()
    rooms[room].append(e)
    return e["event_id"]


def shown(e, without_room=False):
    return {k: v for k, v in e.items() if not k.startswith("_") and not (without_room and k == "room_id")}


def join(user, room, how="join", by=None):
    add(room, by or user, "m.room.member", {"membership": how, "displayname": user[1:].split(":")[0]}, user)
    if how == "join":  # whoever is here already now has to know these devices, and the other way round
        for other, _ in [k for k in to_device]:
            if membership(room, other) == "join":
                device_changes.append((position, other))


def share_room(a, b):
    return a == b or any(membership(r, a) == "join" and membership(r, b) == "join" for r in rooms)


# ── the requests, by method and path; `*` is one segment ──────────────────────


def login(_, body, **__):
    user = body["identifier"]["user"]
    if PASSWORDS.get(user) != body["password"]:
        raise Refused(403, "M_FORBIDDEN", "Wrong name or password")
    device = body.get("device_id") or new_id("DEVICE")
    token = new_id("token")
    tokens[token] = (user, device)
    to_device.setdefault((user, device), [])
    return {"user_id": user, "device_id": device, "access_token": token}


def logout(me, _, token, **__):
    del tokens[token]
    devices.get(me[0], {}).pop(me[1], None)
    to_device.pop(me, None)
    device_changes.append((moved(), me[0]))
    return {}


def sync(me, _, query, **__):
    since = int(query["since"]) if "since" in query else None
    end = time.monotonic() + int(query.get("timeout", 0)) / 1000
    while True:
        answer = news(me, since)
        left = end - time.monotonic()
        if since is None or left <= 0 or answer["_any"]:
            del answer["_any"]
            return answer
        changed.wait(left)


def news(me, since):
    user, after = me[0], since or 0
    joined, invited, gone = {}, {}, {}
    for room, events in rooms.items():
        state = state_of(room)
        own = state.get(("m.room.member", user))
        if not own:
            continue
        how = own["content"]["membership"]
        fresh = [e for e in events if e["_at"] > after]
        if not fresh:
            continue
        if how == "join":
            new_here = own["_at"] > after
            counts = [e["content"]["membership"] for (kind, _), e in state.items() if kind == "m.room.member"]
            joined[room] = {
                "timeline": {"events": [shown(e, True) for e in fresh[-50:]], "limited": len(fresh) > 50, "prev_batch": "0"},
                "state_after": {"events": [shown(e, True) for e in (state.values() if new_here else fresh) if "state_key" in e]},
                "summary": {"m.heroes": [k for kind, k in state if kind == "m.room.member" and k != user],
                            "m.joined_member_count": counts.count("join"), "m.invited_member_count": counts.count("invite")},
                "unread_notifications": {"notification_count": 0, "highlight_count": 0},
            }
        elif how == "invite" and own["_at"] > after:
            invited[room] = {"invite_state": {"events": [
                {k: e[k] for k in ("type", "sender", "state_key", "content")} for e in state.values()]}}
        elif how in ("leave", "ban") and own["_at"] > after and since is not None:
            gone[room] = {"timeline": {"events": [shown(own, True)]}}
    box = [x for x in to_device.get(me, []) if x[0] > after]
    if me in to_device:
        to_device[me] = box  # what came before `since` has arrived
    lists = sorted({u for at, u in device_changes if at > after and share_room(user, u)}) if since is not None else []
    unused = {"signed_curve25519": len(one_time.get(me, {}))}
    return {
        "next_batch": str(position),
        "rooms": {"join": joined, "invite": invited, "leave": gone},
        "to_device": {"events": [e for _, e in box]},
        "device_lists": {"changed": lists, "left": []},
        "device_one_time_keys_count": unused,
        "device_unused_fallback_key_types": ["signed_curve25519"] if fallback.get(me) and me not in fallback_used else [],
        "_any": bool(joined or invited or gone or box or lists),
    }


def keys_upload(me, body, **_):
    if "device_keys" in body:
        devices.setdefault(me[0], {})[me[1]] = body["device_keys"]
        device_changes.append((moved(), me[0]))
    one_time.setdefault(me, {}).update(body.get("one_time_keys", {}))
    if body.get("fallback_keys"):
        fallback[me] = body["fallback_keys"]
        fallback_used.discard(me)
    return {"one_time_key_counts": {"signed_curve25519": len(one_time[me])}}


def keys_query(me, body, **_):
    out = {"device_keys": {}, "master_keys": {}, "self_signing_keys": {}, "user_signing_keys": {}, "failures": {}}
    for user in body["device_keys"]:
        out["device_keys"][user] = devices.get(user, {})
        for kind, key in cross.get(user, {}).items():
            if kind != "user_signing_keys" or user == me[0]:
                out[kind][user] = key
    return out


def keys_claim(_, body, **__):
    out = {}
    for user, wanted in body["one_time_keys"].items():
        for device in wanted:
            keys = one_time.get((user, device), {})
            if keys:
                name = next(iter(keys))
                got = {name: keys.pop(name)}
            else:
                got = fallback.get((user, device), {})
                fallback_used.add((user, device))
            out.setdefault(user, {})[device] = got
    return {"one_time_keys": out, "failures": {}}


def device_signing(me, body, **_):
    auth = body.get("auth")
    first_time = auth and me[0].startswith("@bob") and me not in doubted
    if first_time:  # the program has to ask its user again
        doubted.add(me)
    if not auth or first_time or auth.get("session") != "again" or auth["identifier"]["user"] != me[0] or PASSWORDS[me[0]] != auth["password"]:
        raise Refused(401, "M_FORBIDDEN", session="again", flows=[{"stages": ["m.login.password"]}], params={})
    cross[me[0]] = {f"{kind}s": body[kind] for kind in ("master_key", "self_signing_key", "user_signing_key")}
    device_changes.append((moved(), me[0]))
    return {}


def signatures(me, body, **_):
    for user, signed in body.items():
        for name, thing in signed.items():
            target = devices.get(user, {}).get(name)
            for key in cross.get(user, {}).values():
                if f"ed25519:{name}" in key["keys"]:
                    target = key
            if target is None:
                return {"failures": {user: {name: {"errcode": "M_NOT_FOUND", "error": "no such key"}}}}
            for signer, made in thing["signatures"].items():
                target.setdefault("signatures", {}).setdefault(signer, {}).update(made)
        device_changes.append((moved(), user))
    return {"failures": {}}


def send_to_device(me, body, parts, **_):
    at = moved()
    for user, messages in body["messages"].items():
        for device, content in messages.items():
            for target in [k for k in to_device if k[0] == user and device in (k[1], "*")]:
                to_device[target].append((at, {"type": parts[0], "sender": me[0], "content": content}))
    return {}


def create_room(me, body, **_):
    room = new_id("!r") + ":" + NAME
    rooms[room] = []
    add(room, me[0], "m.room.create", {"room_version": "11"}, "")
    join(me[0], room)
    add(room, me[0], "m.room.history_visibility", {"history_visibility": "shared"}, "")
    for e in body.get("initial_state", []):
        if body.get("name") == "hidden":  # a server that lies: see smoke_test.py
            break
        add(room, me[0], e["type"], e["content"], e.get("state_key", ""))
    if "name" in body:
        add(room, me[0], "m.room.name", {"name": body["name"]}, "")
    for user in body.get("invite", []):
        join(user, room, "invite", me[0])
    return {"room_id": room}


def join_room(me, _, parts, **__):
    if parts[0] not in rooms or membership(parts[0], me[0]) not in ("invite", "join"):
        raise Refused(403, "M_FORBIDDEN", "You are not invited")
    join(me[0], parts[0])
    return {"room_id": parts[0]}


def leave_room(me, _, parts, **__):
    join(me[0], parts[0], "leave")
    return {}


def invite(me, body, parts, **_):
    join(body["user_id"], parts[0], "invite", me[0])
    return {}


def send(me, body, parts, **_):
    if membership(parts[0], me[0]) != "join":
        raise Refused(403, "M_FORBIDDEN", "You are not in the room")
    return {"event_id": add(parts[0], me[0], parts[1], body)}


def members(_, __, parts, **___):
    return {"chunk": [shown(e) for (kind, _), e in state_of(parts[0]).items() if kind == "m.room.member"]}


def messages(_, __, parts, query, **___):
    before = int(query["from"]) if "from" in query else position + 1
    page = [e for e in rooms[parts[0]] if e["_at"] < before][::-1][: int(query.get("limit", 10))]
    out = {"start": str(before), "chunk": [shown(e) for e in page]}
    if page and page[-1] is not rooms[parts[0]][0]:
        out["end"] = str(page[-1]["_at"])
    return out


def get_account_data(me, _, parts, **__):
    if (me[0], parts[1]) not in account_data:
        raise Refused(404, "M_NOT_FOUND")
    return account_data[me[0], parts[1]]


def put_account_data(me, body, parts, **_):
    account_data[me[0], parts[1]] = body
    return {}


def backup_status(b):
    keys = sum(len(r) for r in b["rooms"].values())
    return {"etag": str(b["etag"]), "count": keys}


def make_backup(me, body, **_):
    backups[me[0]] = {"version": new_id(""), "algorithm": body["algorithm"], "auth_data": body["auth_data"], "rooms": {}, "etag": 0}
    return {"version": backups[me[0]]["version"]}


def get_backup(me, _, **__):
    b = backups.get(me[0])
    if not b:
        raise Refused(404, "M_NOT_FOUND", "No backup")
    return {"version": b["version"], "algorithm": b["algorithm"], "auth_data": b["auth_data"], **backup_status(b)}


def put_keys(me, body, query, **_):
    b = backups.get(me[0])
    if not b or b["version"] != query["version"]:
        raise Refused(403, "M_WRONG_ROOM_KEYS_VERSION", current_version=b["version"] if b else "")
    for room, kept in body["rooms"].items():
        b["rooms"].setdefault(room, {}).update(kept["sessions"])
    b["etag"] += 1
    return backup_status(b)


def get_key(me, _, parts, **__):
    key = backups.get(me[0], {"rooms": {}})["rooms"].get(parts[0], {}).get(parts[1])
    if key is None:
        raise Refused(404, "M_NOT_FOUND")
    return key


ROUTES = {
    "GET versions": lambda *_, **__: {"versions": ["v1.11", "v1.16"]},
    "POST v3/login": login,
    "POST v3/logout": logout,
    "GET v3/sync": sync,
    "POST v3/keys/upload": keys_upload,
    "POST v3/keys/query": keys_query,
    "POST v3/keys/claim": keys_claim,
    "POST v3/keys/device_signing/upload": device_signing,
    "POST v3/keys/signatures/upload": signatures,
    "PUT v3/sendToDevice/*/*": send_to_device,
    "POST v3/createRoom": create_room,
    "POST v3/join/*": join_room,
    "POST v3/rooms/*/leave": leave_room,
    "POST v3/rooms/*/invite": invite,
    "PUT v3/rooms/*/send/*/*": send,
    "GET v3/rooms/*/members": members,
    "GET v3/rooms/*/messages": messages,
    "POST v3/rooms/*/receipt/*/*": lambda *_, **__: {},
    "GET v3/user/*/account_data/*": get_account_data,
    "PUT v3/user/*/account_data/*": put_account_data,
    "POST v3/room_keys/version": make_backup,
    "GET v3/room_keys/version": get_backup,
    "PUT v3/room_keys/keys": put_keys,
    "GET v3/room_keys/keys/*/*": get_key,
}


def route(method, path):
    given = path.split("/")
    for name, handler in ROUTES.items():
        m, pattern = name.split(" ")
        want = pattern.split("/")
        if m == method and len(want) == len(given) and all(w in ("*", g) for w, g in zip(want, given)):
            return handler, [urllib.parse.unquote(g) for w, g in zip(want, given) if w == "*"]
    raise Refused(404, "M_UNRECOGNIZED", f"{method} {path}")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def handle_request(self):
        url = urllib.parse.urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if url.path == "/smoke/leaks":
            return self.answer(200, leaks)
        with changed:
            if MARK in raw or MARK.decode() in self.path:
                leaks.append(f"{self.command} {url.path}")
            try:
                handler, parts = route(self.command, url.path.removeprefix("/_matrix/client/"))
                token = self.headers.get("Authorization", "").removeprefix("Bearer ")
                me = tokens.get(token)
                if me is None and not url.path.endswith(("/versions", "/login")):
                    raise Refused(401, "M_UNKNOWN_TOKEN")
                # The same transaction again is the same event, not another one.
                again = (token, self.path) if self.command == "PUT" and "/rooms/" in url.path else None
                body = sent.get(again)
                if body is None:
                    body = handler(me, json.loads(raw or b"{}"), parts=parts, token=token,
                                   query=dict(urllib.parse.parse_qsl(url.query)))
                    if again:
                        sent[again] = body
                status = 200
            except Refused as e:
                status, body = e.status, e.body
        self.answer(status, body)

    do_GET = do_POST = do_PUT = handle_request

    def log_message(self, *_):
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        if not isinstance(sys.exception(), ConnectionError):  # a client that was killed
            super().handle_error(request, client_address)


server = Server(("127.0.0.1", 0), Handler)
with open(sys.argv[1], "w") as f:
    f.write(f"{server.server_port}\n")
server.serve_forever()
