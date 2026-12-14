#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""example-apps/matrix-chat talks to sdk_bot.py through a real homeserver.

    MATRIX_LIVE="python3 -I modules/matrix-crypto/tools/sdk_chat.py <matrix-chat>" \\
        modules/matrix-crypto/tools/live.sh <tuwunel>

live.sh adds the server and the SDK's program to the arguments.
"""

import os
import re
import subprocess
import sys
import tempfile
import threading

APP, URL, ORACLE = sys.argv[1:4]
HERE = os.path.dirname(os.path.abspath(__file__))


class Program:
    def __init__(self, name, *argv):
        self.name = name
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.limit = threading.Timer(120, self.p.kill)
        self.limit.daemon = True
        self.limit.start()

    def type(self, text):
        self.p.stdin.write(text.encode() + b"\n")
        self.p.stdin.flush()

    def expect(self, pattern):
        for line in self.p.stdout:
            line = line.decode().rstrip("\n")
            print(f"  {self.name:>4} {line}", flush=True)
            if found := re.search(pattern, line):
                return found
        sys.exit(f"FAIL {self.name} ended, or took two minutes, before: {pattern}")


with tempfile.TemporaryDirectory() as work:
    bot = Program("bot", sys.executable, "-I", os.path.join(HERE, "sdk_bot.py"), URL, ORACLE, "bob", "pw-bob-long")
    bot.expect("^ready")
    app = Program("app", APP, "--dir", os.path.join(work, "a"), "--server", URL, "--user", "@alice:localhost")
    app.type("pw-alice-long")
    app.expect("/help shows")
    app.type("/dm @bob:localhost")
    app.expect("bob.* joined")
    app.type("hello 👋")
    bot.expect("^read .*UnverifiedIdentity.* hello 👋$")
    app.expect("echo: hello 👋$")
    app.type("/verify @bob:localhost")
    numbers = app.expect(r"^    (\d+ \d+ \d+)$").group(1)
    if bot.expect("^compare (.*)").group(1) != numbers:
        sys.exit("FAIL the numbers differ")
    app.type("/yes")
    app.expect("^. Verified: @bob:localhost")
    bot.expect("^verified @alice:localhost")
    app.type("now it is you")
    bot.expect("^read .* now it is you$")
    app.expect(r"\[verified\] .*: echo: now it is you$")
    app.type("/quit")
    if app.p.wait(timeout=20) != 0:
        sys.exit("FAIL the app ended with an error")
    bot.p.kill()
print("PASS")
