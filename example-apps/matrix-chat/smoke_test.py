#!/usr/bin/env python3
"""Drives the program through pipes, as two people with several devices.

    smoke_test.py BINARY SERVER_URL WORK_DIRECTORY

The server needs the accounts alice, bob and carol with the passwords
pw-alice-long, pw-bob-long and pw-carol-long, new ones. smoke.sh runs this against
smoke_server.py; any homeserver on this machine will do. Carol logs in through the
OAuth 2.0 API; on another server that needs SMOKE_BROWSER, the path of zig-libs'
modules/matrix-client/tools/browser.py, which fills in the server's pages, and
SMOKE_TOKEN_LIFE, seconds after which an access token has run out. Without them the
step is left out. With SMOKE_LOGIN=browser everybody logs in that way, for a server
that takes no password itself.
"""

import os
import queue
import re
import select
import subprocess
import sys
import termios
import threading
import time
import urllib.request

BINARY, URL, WORK = sys.argv[1:4]
SERVER_NAME = os.environ.get("SMOKE_SERVER_NAME", "localhost")
WAIT = float(os.environ.get("SMOKE_WAIT", "40"))
ALL_BROWSER = os.environ.get("SMOKE_LOGIN") == "browser"
# smoke_server.py looks for this word in everything it is sent.
MARK = "xyzzy"


class Device:
    def __init__(self, name, user, directory, password=None, flags=()):
        self.name = name
        self.lines = queue.Queue()
        self.p = subprocess.Popen(
            [BINARY, "--dir", os.path.join(WORK, directory), "--server", URL,
             "--user", f"@{user}:{SERVER_NAME}", "--name", name, *(["--password"] if password and not ALL_BROWSER else []), *flags],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env={**os.environ, "TZ": "UTC"},
        )
        threading.Thread(target=self.read, daemon=True).start()
        if password and ALL_BROWSER:
            self.use_browser(user)
        elif password:
            self.type(password, shown="(password)")

    def read(self):
        for line in self.p.stdout:
            line = line.decode("utf-8").rstrip("\n")
            print(f"  {self.name:>8} < {line}", flush=True)
            self.lines.put(line)
        self.lines.put(None)

    def type(self, text, shown=None):
        print(f"  {self.name:>8} > {shown or text}", flush=True)
        self.p.stdin.write(text.encode() + b"\n")
        self.p.stdin.flush()

    def expect(self, pattern, never=None):
        """The first line from here on that `pattern` is found in."""
        end = time.monotonic() + WAIT
        while True:
            try:
                line = self.lines.get(timeout=max(0, end - time.monotonic()))
            except queue.Empty:
                sys.exit(f"FAIL {self.name}: waited {WAIT:.0f} s for: {pattern}")
            if line is None:
                sys.exit(f"FAIL {self.name}: ended while waiting for: {pattern}")
            if never and re.search(never, line):
                sys.exit(f"FAIL {self.name}: {line}")
            if found := re.search(pattern, line):
                return found

    def use_browser(self, user):
        code = self.expect(r"To log in.* code (\S+);").group(1)
        browser(self.expect(r"^    (http\S+)$").group(1), user, code)

    def stop(self, last="/quit"):
        self.type(last)
        if self.p.wait(timeout=WAIT) != 0:
            sys.exit(f"FAIL {self.name}: ended with {self.p.returncode}")
        while (line := self.lines.get(timeout=WAIT)) is not None:
            if re.search("panic|exception|fault", line):
                sys.exit(f"FAIL {self.name}: {line}")


def step(text):
    print(f"== {text}", flush=True)


def says(sender, receivers, text, note=""):
    sender.type(text)
    sender.expect(re.escape(f": {text}"), never="Not done")
    for r in receivers:
        r.expect(note + ".*" + re.escape(f": {text}") + "$")


def browser(url, user, code=""):
    """What the person does with an address the program shows."""
    if os.environ.get("SMOKE_SERVER"):
        urllib.request.urlopen(f"{url}&user={user}", timeout=WAIT).read()
    else:
        subprocess.run([sys.executable, "-I", os.environ["SMOKE_BROWSER"], url, user, f"pw-{user}-long", f"code={code}"], check=True, timeout=WAIT)


def emoji(device):
    device.expect("show the same")
    out = [device.expect(r"^    (.*)$").group(1) for _ in range(7)]
    device.expect("/yes")
    return out


def compare(a, b):
    ea, eb = emoji(a), emoji(b)
    if ea != eb:
        sys.exit(f"FAIL the emoji differ: {ea} {eb}")
    a.type("/yes")
    b.type("/yes")
    a.expect("Verified")
    b.expect("Verified")


# The first list of rooms. A server may have put a new account into one already.
LISTED = r"No rooms yet|^  \[1\]"
# Its own new room. Synapse may show one before the event that encrypts it.
ENCRYPTED = "── encrypted" if os.environ.get("SMOKE_SERVER") else "── encrypted|Messages here are encrypted"
bob_id = f"@bob:{SERVER_NAME}"

step("two new accounts log in")
alice = Device("alice", "alice", "alice", "pw-alice-long")
alice.expect(LISTED)
bob = Device("bob", "bob", "bob", "pw-bob-long")
if os.environ.get("SMOKE_SERVER"):  # ours wants bob's password twice
    bob.expect("wants your password once more")
    bob.type("pw-bob-long", shown="(password)")
bob.expect(LISTED)

step("an encrypted room for two")
alice.type(f"/dm {bob_id}")
alice.expect(ENCRYPTED)
number = bob.expect(r"Invitation to \[(\d+)\]").group(1)
bob.type(f"/join {number}")
bob.expect("── encrypted, 2 members")
alice.expect("bob.* joined")
says(alice, [bob], f"hello {MARK} 👋 žluťoučký kůň")
says(bob, [alice], f"hello back {MARK}")

step("the two verify each other")
alice.type(f"/verify {bob_id}")
bob.expect("wants to verify")
bob.type("/accept")
compare(alice, bob)
says(alice, [bob], f"sure it is you {MARK}", note=r"\[verified\]")
says(bob, [alice], f"and you {MARK}", note=r"\[verified\]")

if os.environ.get("SMOKE_SERVER"):
    step("a server that hides that a room is encrypted gets nothing")
    alice.type("/create hidden")
    alice.expect("hidden ── NOT encrypted")
    alice.type(f"a secret {MARK}")
    alice.expect("Not sent: this room is NOT encrypted", never="a secret")
    alice.type("/plain")
    alice.expect("not encrypted, until")
    says(alice, [], "nothing secret")

step("killed, and started again without a password")
alice.p.kill()
alice.p.wait()
bob.type(f"while you were away {MARK}")
bob.expect("while you were away")
alice = Device("alice", "alice", "alice")
number = alice.expect(r"^  \[(\d+)\] bob").group(1)
alice.type(f"/room {number}")
alice.expect(f"hello {MARK}", never="no key|cannot be read")
alice.expect(f"hello back {MARK}", never="no key|cannot be read")
alice.expect(rf"\[verified\].*while you were away {MARK}", never="no key|cannot be read")
says(alice, [bob], f"back again {MARK}", note=r"\[verified\]")

step("the keys go to a backup; a new device opens it with the recovery key")
alice.type("/backup")
recovery_key = alice.expect(r"^    (E[A-Za-z0-9 ]+)$").group(1)
second = Device("alice2", "alice", "alice2", "pw-alice-long")
second.expect("new to your account")
number = second.expect(r"^  \[(\d+)\] bob").group(1)
second.type("/recover")
second.type(recovery_key, shown="(recovery key)")
second.expect("verified now")
second.expect("backup is open")
second.type(f"/room {number}")
second.expect(f"hello {MARK}", never="no key|cannot be read")
second.expect(f"back again {MARK}", never="no key|cannot be read")
says(bob, [alice, second], f"hello to both of you {MARK}", note=r"\[verified\]")
says(second, [alice, bob], f"from the new one {MARK}", note=r"\[verified\]")

step("a third device is verified by the first, and gets the keys from it")
third = Device("alice3", "alice", "alice3", "pw-alice-long")
third.expect("new to your account")
number = third.expect(r"^  \[(\d+)\] bob").group(1)
third.type("/verify")
alice.expect("wants to verify")
alice.type("/accept")
compare(alice, third)
third.type(f"/room {number}")
third.expect(f"hello {MARK}", never="cannot be read")
says(third, [bob], f"me once more {MARK}", note=r"\[verified\]")

step("a device logs out")
third.stop("/logout yes")
third = Device("alice3", "alice", "alice3", flags=["--password"])  # no session: it asks for the password
third.p.stdin.close()
if third.p.wait(timeout=WAIT) == 0:
    sys.exit("FAIL the device still has a session after the logout")

step("who is invited later can read what was written before")
alice.type("/create letters")
alice.expect("letters ── encrypted|Messages here are encrypted")
says(alice, [], f"before anybody else was here {MARK}")
alice.type(f"/invite {bob_id}")
number = bob.expect(r"Invitation to \[(\d+)\]").group(1)
bob.type(f"/join {number}")
bob.expect("gave you the keys of what was written in")
bob.expect(rf"\[sender not proven\] alice.*: before anybody else was here {MARK}")
says(alice, [bob], f"and now you are {MARK}", note=r"\[verified\]")
alice.type("/room 1")
bob.type("/room 1")

if os.environ.get("SMOKE_SERVER") or os.environ.get("SMOKE_BROWSER"):
    step("a new account logs in with a browser")
    carol = Device("carol", "carol", "carol")
    carol.use_browser("carol")
    if os.environ.get("SMOKE_SERVER"):  # ours wants a yes for the new keys as well
        carol.expect("wants your yes")
        page = carol.expect(r"^    (http\S+)$").group(1)
        carol.type("", shown="(Enter, too early)")
        carol.expect("wants your yes")
        browser(page, "carol")
        carol.type("", shown="(Enter)")
    carol.expect(LISTED, never="wants your yes")
    carol.type(f"/dm {bob_id}")
    carol.expect(ENCRYPTED)
    number = bob.expect(r"Invitation to \[(\d+)\]").group(1)
    bob.type(f"/join {number}")
    bob.expect("── encrypted, 2 members")
    carol.expect("bob.* joined")
    says(carol, [bob], f"no password typed {MARK}")

    step("killed, and started again when its token has run out")
    carol.p.kill()
    carol.p.wait()
    time.sleep(float(os.environ.get("SMOKE_TOKEN_LIFE", "5")))
    carol = Device("carol", "carol", "carol")
    number = carol.expect(r"^  \[(\d+)\] bob").group(1)
    carol.type(f"/room {number}")
    carol.expect(f"no password typed {MARK}", never="no key|cannot be read")
    says(bob, [carol], f"still there? {MARK}")
    time.sleep(float(os.environ.get("SMOKE_TOKEN_LIFE", "5")))
    says(carol, [bob], f"yes {MARK}")
    carol.stop("/logout yes")
    if os.environ.get("SMOKE_SERVER") and (left := urllib.request.urlopen(f"{URL}/smoke/devices?carol").read()) != b"[]":
        sys.exit(f"FAIL the server still has devices of carol: {left}")

step("on a terminal")
second.stop()
master, slave = os.openpty()
before = termios.tcgetattr(slave)
p = subprocess.Popen([BINARY, "--dir", os.path.join(WORK, "alice2")], stdin=slave, stdout=slave, stderr=slave)
screen = b""


def until(want, after=0):
    global screen
    end = time.monotonic() + WAIT
    while want not in screen[after:]:
        if not select.select([master], [], [], max(0, end - time.monotonic()))[0]:
            sys.exit(f"FAIL the terminal: waited for {want!r} in {screen[after:]!r}")
        screen += os.read(master, 4096)
    return len(screen)


seen = until(b"/help shows the commands")
seen = until(b"> ", seen)
if termios.tcgetattr(slave)[3] & termios.ECHO:
    sys.exit("FAIL the terminal still echoes: a password would be seen")
os.write(master, b"/roomx\x7f\x1b[Ds\r")
until("] bob".encode(), seen)
os.write(master, b"half a line\x03\x03")  # the first Ctrl-C empties the line
if p.wait(timeout=WAIT) != 0:
    sys.exit("FAIL the terminal: ended with an error")
if termios.tcgetattr(slave) != before:
    sys.exit("FAIL the terminal is not as it was")

for device in (alice, bob):
    device.stop()
print("PASS")
