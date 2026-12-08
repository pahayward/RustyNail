#!/usr/bin/env python3
"""Console API client for the lab (stdlib only). Keeps a session per name.

  api.py [-s NAME] login USER PASSWORD       sign in; stores cookie + CSRF token
  api.py [-s NAME] METHOD PATH [JSON]        prints "<status> <json body>"
"""
import json, os, ssl, sys, urllib.request, urllib.error

BASE = os.environ.get("CONSOLE", "https://10.30.0.5:8443")
args = sys.argv[1:]
name = "default"
if args[:1] == ["-s"]:
    name, args = args[1], args[2:]
store = f"/tmp/session-{name}.json"
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE  # lab console uses a self-signed certificate


def call(method, path, body=None, sess=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("content-type", "application/json")
    if sess:
        req.add_header("cookie", sess["cookie"])
        req.add_header("x-csrf-token", sess["csrf"])
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


if args[0] == "login":
    st, h, b = call("POST", "/api/auth/login", {"username": args[1], "password": args[2]})
    if st != 200:
        print(st, b.decode())
        sys.exit(1)
    cookie = h["set-cookie"].split(";")[0]
    json.dump({"cookie": cookie, "csrf": json.loads(b)["csrf_token"]}, open(store, "w"))
    print(st, "signed in")
else:
    sess = json.load(open(store)) if os.path.exists(store) else None
    body = json.loads(args[2]) if len(args) > 2 else ({} if args[0] != "GET" else None)
    st, h, b = call(args[0], args[1], body, sess)
    print(st, b.decode() or "{}")
