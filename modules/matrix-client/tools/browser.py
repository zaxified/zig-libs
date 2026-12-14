#!/usr/bin/env python3
"""The browser step of an OAuth 2.0 login, without a browser.

    browser.py <url> <user> <password> [deny] [code=<user code>]

Opens the URL, fills in and submits the forms the server shows (password, then
consent) and follows its redirects. Prints the first redirect that leaves the
server, which is the one meant for the client, or "done" when a page without a
form is reached (the device grant ends on one). With `deny` the consent is
refused; `code` is typed where the device grant asks for it. Ends with an error
when it was never asked for consent. Keeps cookies, runs no script. For servers on
this machine only: it answers whatever form it is given.
"""

import http.cookiejar
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser


class Forms(HTMLParser):
    """The forms of a page: action, method, fields, buttons."""

    def __init__(self, text):
        super().__init__()
        self.forms = []
        self.open = None
        self.button = None
        self.refresh = None
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "meta" and (a.get("http-equiv") or "").lower() == "refresh":
            found = re.search(r"url=(.*)", a.get("content") or "", re.I)
            self.refresh = found and found.group(1)
        if tag == "form":
            self.open = {"action": a.get("action") or "", "method": (a.get("method") or "get").lower(), "fields": {}, "types": {}, "buttons": []}
            self.forms.append(self.open)
        if self.open is None:
            return
        if tag == "input" and a.get("type") == "submit":
            self.open["buttons"].append([a.get("name"), a.get("value") or "", a.get("value") or ""])
        elif tag == "input" and a.get("name"):
            # A box is there to be ticked ("I know this device").
            if a.get("type") == "radio" and "checked" not in a:
                return
            self.open["fields"][a["name"]] = a.get("value") or ("on" if a.get("type") == "checkbox" else "")
            self.open["types"][a["name"]] = a.get("type") or "text"
        elif tag == "button" and (a.get("type") or "submit") == "submit":
            self.button = [a.get("name"), a.get("value") or "", ""]
            self.open["buttons"].append(self.button)

    def handle_data(self, data):
        if self.button is not None:
            self.button[2] += data

    def handle_endtag(self, tag):
        if tag == "button":
            self.button = None
        elif tag == "form":
            self.open = None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def main():
    url, user, password = sys.argv[1:4]
    deny = "deny" in sys.argv[4:]
    user_code = next((a[5:] for a in sys.argv[4:] if a.startswith("code=")), None)
    origin = urllib.parse.urlsplit(url)[:2]
    if urllib.parse.urlsplit(url).hostname not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("only for a server on this machine")
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    data = None
    consented = False
    for _ in range(20):
        request = urllib.request.Request(url, data=data)
        if data is not None:
            request.add_header("Origin", "://".join(origin))
        try:
            answer = opener.open(request, timeout=20)
        except urllib.error.HTTPError as e:
            answer = e
        page = Forms("") if answer.status // 100 == 3 else Forms(answer.read().decode())
        location = answer.headers["Location"] if answer.status in (301, 302, 303, 307, 308) else page.refresh
        if location:
            target = urllib.parse.urljoin(url, location)
            if urllib.parse.urlsplit(target)[:2] != origin:
                print(target)
                return
            if answer.status not in (307, 308):
                data = None
            url = target
            continue
        if answer.status != 200:
            sys.exit("status %d at %s" % (answer.status, url.split("?")[0]))
        forms = [f for f in page.forms if f["method"] == "post" or f["fields"]]
        # Not the forms that only lead away from this account.
        leave = "log ?out|sign ?out|different|another account"
        forms = [f for f in forms if not f["buttons"] or not all(re.search(leave, b[2], re.I) for b in f["buttons"])]
        if not forms:
            if not consented:
                sys.exit("no consent was asked for, the last page is %s" % url.split("?")[0])
            print("done")
            return
        wanted = "deny|cancel|reject" if deny else "approve|allow|continue|confirm|sign in|accept|grant|consent"
        passwords = [f for f in forms if "password" in f["types"].values()]
        form = (passwords or [f for f in forms if any(re.search(wanted, b[2] + b[1], re.I) for b in f["buttons"])] or forms)[0]
        consented = consented or form not in passwords
        fields = form["fields"]
        for name, kind in form["types"].items():
            if kind == "password":
                fields[name] = password
            elif kind != "hidden" and "code" in name and user_code and not fields[name]:
                fields[name] = user_code
            elif kind != "hidden" and "user" in name and "code" not in name:
                fields[name] = user
        for name, value, label in form["buttons"]:
            if name and re.search(wanted, label + value, re.I):
                fields[name] = value
                break
        target = urllib.parse.urljoin(url, form["action"])
        encoded = urllib.parse.urlencode(fields)
        if form["method"] == "post":
            data = encoded.encode()
        else:
            data = None
            target = target.split("?")[0] + "?" + encoded
        url = target
    sys.exit("too many pages")


main()
