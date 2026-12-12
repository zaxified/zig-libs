#!/usr/bin/env python3
"""Cases for the matrix-sdk-base oracle: one JSON object per line on stdout.

Every case is {"id", "own", "syncs": [/sync responses]}. The responses are what a
homeserver sends; both the SDK (src/main.rs) and matrix-client read the same text.
"""
import json

OWN = "@me:e"
R = "!r:e"


def ev(kind, key, content, sender="@a:e"):
    return {"type": kind, "state_key": key, "sender": sender, "content": content,
            "event_id": "$%s%s" % (kind.replace(".", ""), key.replace("@", "").replace(":", "")),
            "origin_server_ts": 1}


def member(user, membership, name=None, avatar=None):
    c = {"membership": membership}
    if name is not None:
        c["displayname"] = name
    if avatar is not None:
        c["avatar_url"] = avatar
    return ev("m.room.member", user, c, sender=user)


def create():
    return ev("m.room.create", "", {"creator": "@a:e", "room_version": "10"})


def join(room_id=R, state=(), timeline=(), summary=None, unread=None, state_after=None):
    r = {}
    if state_after is not None:
        r["state_after"] = {"events": list(state_after)}
    else:
        r["state"] = {"events": list(state)}
    r["timeline"] = {"events": list(timeline), "limited": False}
    if summary is not None:
        r["summary"] = summary
    if unread is not None:
        r["unread_notifications"] = unread
    return {"join": {room_id: r}}


def sync(rooms, token="s"):
    return {"next_batch": token, "rooms": rooms}


cases = []


def case(cid, *syncs, own=OWN):
    # Every response gets its own token: the SDK ignores a response whose
    # next_batch it has seen.
    for i, sy in enumerate(syncs):
        sy["next_batch"] = "s%d" % (i + 1)
    cases.append({"id": cid, "own": own, "syncs": list(syncs)})


def me_in(*more):
    return [create(), member(OWN, "join", "Me")] + list(more)


def name(n):
    return ev("m.room.name", "", {"name": n})


def alias(a):
    return ev("m.room.canonical_alias", "", {"alias": a})


def summ(heroes, joined, invited):
    s = {"m.joined_member_count": joined, "m.invited_member_count": invited}
    if heroes is not None:
        s["m.heroes"] = heroes
    return s


a, b, c, d, e = ["@%s:e" % x for x in "abcde"]

# Names.
case("name-given", sync(join(state=me_in(name("Team")))))
case("name-padded", sync(join(state=me_in(name("  Team  ")))))
case("name-empty-clears", sync(join(state=me_in(name("Team")))), sync(join(state=[name("")])))
case("alias-only", sync(join(state=me_in(alias("#team:e")))))
case("alias-invalid", sync(join(state=me_in(alias("team")))))
case("name-and-alias", sync(join(state=me_in(name("Team"), alias("#team:e")))))
case("alias-removed", sync(join(state=me_in(alias("#team:e")))), sync(join(state=[ev("m.room.canonical_alias", "", {})])))
# Heroes and counts.
four = [member(u, "join", n) for u, n in [(a, "Alice"), (b, "Bob"), (c, "Carol"), (d, "Dave")]]
case("heroes-1-of-2", sync(join(state=me_in(member(a, "join", "Alice")), summary=summ([a], 2, 0))))
case("heroes-2-of-3", sync(join(state=me_in(member(a, "join", "Alice"), member(b, "join", "Bob")), summary=summ([a, b], 3, 0))))
case("heroes-3-of-6", sync(join(state=me_in(*four), summary=summ([a, b, c], 6, 0))))
case("heroes-with-invited", sync(join(state=me_in(member(a, "join", "Alice"), member(b, "invite", "Bob")), summary=summ([a, b], 2, 1))))
case("heroes-unsorted", sync(join(state=me_in(member(b, "join", "Bob"), member(a, "join", "Alice")), summary=summ([b, a], 3, 0))))
case("heroes-with-self", sync(join(state=me_in(member(a, "join", "Alice")), summary=summ([OWN, a], 2, 0))))
case("no-summary-2", sync(join(state=me_in(member(a, "join", "Alice")))))
case("no-summary-3", sync(join(state=me_in(member(a, "join", "Alice"), member(b, "join", "Bob")))))
case("no-summary-7", sync(join(state=me_in(*[member("@%s:e" % x, "join", x.upper()) for x in "abcdefg"]))))
case("alone", sync(join(state=me_in())))
case("alone-heroes-left", sync(join(state=me_in(member(a, "leave", "Alice")), summary=summ([a], 1, 0))))
case("alone-no-summary-left", sync(join(state=me_in(member(a, "leave", "Alice")))))
case("banned-only", sync(join(state=me_in(member(a, "ban", "Alice")))))
case("hero-without-name", sync(join(state=me_in(member(a, "join")), summary=summ([a], 2, 0))))
case("counts-only", sync(join(state=me_in(), summary=summ(None, 5, 2))))
case("counts-kept", sync(join(state=me_in(member(a, "join", "Alice")), summary=summ([a], 2, 0))),
     sync(join(state=[], summary={"m.invited_member_count": 1})))
# Display names of members.
case("ambiguous-same", sync(join(state=me_in(member(a, "join", "Al"), member(b, "join", "Al")))))
case("ambiguous-case", sync(join(state=me_in(member(a, "join", "Al"), member(b, "join", "al")))))
case("ambiguous-space", sync(join(state=me_in(member(a, "join", "Al"), member(b, "join", "A l")))))
case("ambiguous-invisible", sync(join(state=me_in(member(a, "join", "Al"), member(b, "join", "A​l")))))
case("ambiguous-with-left", sync(join(state=me_in(member(a, "join", "Al"), member(b, "leave", "Al")))))
case("ambiguous-with-invited", sync(join(state=me_in(member(a, "join", "Al"), member(b, "invite", "Al")))))
case("ambiguous-with-self", sync(join(state=me_in(member(a, "join", "Me")))))
case("ambiguous-three", sync(join(state=me_in(member(a, "join", "Al"), member(b, "join", "Al"), member(c, "join", "Al")))))
case("ambiguous-resolved", sync(join(state=me_in(member(a, "join", "Al"), member(b, "join", "Al")))),
     sync(join(state=[member(b, "join", "Bo")])))
case("name-with-at", sync(join(state=me_in(member(a, "join", "x@y")))))
case("name-none", sync(join(state=me_in(member(a, "join")))))
case("name-lookalike", sync(join(state=me_in(member(a, "join", "a"), member(b, "join", "а")))))
case("name-padded-member", sync(join(state=me_in(member(a, "join", "  Al  "), member(b, "join", "Al")))))
# Memberships and room states.
case("member-states", sync(join(state=me_in(member(a, "join", "A"), member(b, "invite", "B"), member(c, "leave", "C"),
                                              member(d, "ban", "D"), member(e, "knock", "E")))))
case("invited-room", sync({"invite": {R: {"invite_state": {"events": [
    name("Invite"), member(OWN, "invite", "Me"), member(a, "join", "Alice")]}}}}))
case("invited-no-name", sync({"invite": {R: {"invite_state": {"events": [
    member(OWN, "invite", "Me"), member(a, "join", "Alice")]}}}}))
case("invited-then-joined", sync({"invite": {R: {"invite_state": {"events": [name("Invite")]}}}}),
     sync(join(state=me_in())))
case("knocked-room", sync({"knock": {R: {"knock_state": {"events": [name("Knock")]}}}}))
case("left-room", sync(join(state=me_in(name("Gone")))),
     sync({"leave": {R: {"state": {"events": []}, "timeline": {"events": [member(OWN, "leave", "Me")]}}}}))
case("left-never-joined", sync({"leave": {R: {"state": {"events": [name("Never")]}}}}))
case("two-rooms", sync({**join(R, state=me_in(name("One"))),
                        "invite": {"!i:e": {"invite_state": {"events": [name("Two")]}}}}))
# Encryption.
enc = ev("m.room.encryption", "", {"algorithm": "m.megolm.v1.aes-sha2"})
case("encrypted", sync(join(state=me_in(enc))))
case("encrypted-unnamed-algorithm", sync(join(state=me_in(ev("m.room.encryption", "", {})))))
case("encrypted-not-lifted", sync(join(state=me_in(enc))), sync(join(state=[ev("m.room.encryption", "", {})])))
case("encrypted-left-rejoined", sync(join(state=me_in(enc))),
     sync({"leave": {R: {"state": {"events": []}}}}), sync(join(state=[])))
case("encrypted-in-invite", sync({"invite": {R: {"invite_state": {"events": [enc]}}}}))
case("encrypted-invite-then-join", sync({"invite": {R: {"invite_state": {"events": [enc]}}}}), sync(join(state=me_in())))
case("encrypted-via-timeline", sync(join(timeline=[create(), member(OWN, "join", "Me"), enc])))
# State sources.
case("state-after", sync(join(state_after=me_in(name("After")), timeline=[name("Timeline")])))
case("timeline-state", sync(join(state=me_in(name("State")), timeline=[name("Timeline")])))
case("message-is-no-state", sync(join(state=me_in(), timeline=[{
    "type": "m.room.message", "event_id": "$m", "sender": a, "origin_server_ts": 1,
    "content": {"body": "hi", "msgtype": "m.text"}}])))
case("member-not-user-id", sync(join(state=me_in(ev("m.room.member", "not-an-id", {"membership": "join"})))))
case("member-bad-membership", sync(join(state=me_in(member(a, "dance", "A")))))
# Counts.
case("unread", sync(join(state=me_in(), unread={"highlight_count": 1, "notification_count": 7})))
case("unread-partial", sync(join(state=me_in(), unread={"highlight_count": 1, "notification_count": 7})),
     sync(join(state=[], unread={"notification_count": 2})))

case("unread-absent", sync(join(state=me_in(), unread={"highlight_count": 1, "notification_count": 7})),
     sync(join(state=[])))
case("unread-zero", sync(join(state=me_in(), unread={"highlight_count": 1, "notification_count": 7})),
     sync(join(state=[], unread={})))

for cs in cases:
    print(json.dumps(cs, ensure_ascii=False, separators=(",", ":")))
