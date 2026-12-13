"""A fake OpenID Connect provider for enroll.sh: signs everyone in as the
user in USER_FILE (JSON: sub, email, email_verified, groups) without asking,
and checks what a real provider would: the client's credentials, PKCE
(S256), the redirect URI and the codes. Refuses refreshes while the file
REVOKED exists.

    python3 -I oidc.py PORT CLIENT_ID CLIENT_SECRET USER_FILE REVOKED
"""

import base64
import hashlib
import json
import os
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

PORT, CLIENT, SECRET, USER_FILE, REVOKED = sys.argv[1:6]
ISSUER = f"http://127.0.0.1:{PORT}"
lock = threading.Lock()
codes = {}  # code -> (challenge, redirect_uri)
access = set()
refresh = set()


def s256(verifier):
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def tokens():
    a, r = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
    access.add(a)
    refresh.add(r)
    return {"access_token": a, "refresh_token": r, "token_type": "Bearer", "expires_in": 300}


class Handler(BaseHTTPRequestHandler):
    def send(self, status, body=None, headers=()):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/.well-known/openid-configuration":
            return self.send(200, {
                "issuer": ISSUER,
                "authorization_endpoint": ISSUER + "/authorize",
                "token_endpoint": ISSUER + "/token",
                "userinfo_endpoint": ISSUER + "/userinfo",
            })
        if url.path == "/authorize":
            if (query.get("client_id") != CLIENT or query.get("response_type") != "code"
                    or query.get("code_challenge_method") != "S256"
                    or "openid" not in query.get("scope", "").split()):
                return self.send(400, {"error": "invalid_request"})
            code = secrets.token_urlsafe(16)
            with lock:
                codes[code] = (query["code_challenge"], query["redirect_uri"])
            back = query["redirect_uri"] + "?" + urlencode({"code": code, "state": query["state"]})
            return self.send(302, headers=[("Location", back)])
        if url.path == "/userinfo":
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            with lock:
                known = token in access
            if not known:
                return self.send(401, {"error": "invalid_token"})
            with open(USER_FILE) as f:
                return self.send(200, json.load(f))
        self.send(404, {"error": "not found"})

    def do_POST(self):
        if urlparse(self.path).path != "/token":
            return self.send(404, {"error": "not found"})
        expected = "Basic " + base64.b64encode(f"{CLIENT}:{SECRET}".encode()).decode()
        if self.headers.get("Authorization") != expected:
            return self.send(401, {"error": "invalid_client"})
        length = int(self.headers.get("Content-Length", 0))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        with lock:
            if form.get("grant_type") == "authorization_code":
                challenge, redirect = codes.pop(form.get("code"), (None, None))
                if (challenge is None or redirect != form.get("redirect_uri")
                        or s256(form.get("code_verifier", "")) != challenge):
                    return self.send(400, {"error": "invalid_grant"})
                return self.send(200, tokens())
            if form.get("grant_type") == "refresh_token":
                if os.path.exists(REVOKED) or form.get("refresh_token") not in refresh:
                    return self.send(400, {"error": "invalid_grant",
                                           "error_description": "the session ended"})
                refresh.discard(form["refresh_token"])
                return self.send(200, tokens())
        self.send(400, {"error": "unsupported_grant_type"})

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("127.0.0.1", int(PORT)), Handler).serve_forever()
