"""A deliberately *secure* reference REST API.

Used in the evaluation as a negative control: a well-behaved API should produce
zero (or near-zero) findings, so any finding here counts as a false positive.
It mirrors the shapes of the vulnerable targets — a search endpoint, an
object-by-id endpoint, a login that sets a cookie — but does everything right:

* parameterised data access, input validation, generic error handling,
* output encoding (and JSON content types that cannot execute script),
* per-object ownership checks with a token,
* hardened security headers and properly-flagged cookies.
"""
from __future__ import annotations

import html
from flask import Flask, Response, jsonify, request

USERS = {1: {"owner": "alice", "name": "Alice", "email": "a@x.test"},
         2: {"owner": "bob", "name": "Bob", "email": "b@x.test"}}
TOKENS = {"Bearer tok-alice": "alice", "Bearer tok-bob": "bob"}


def create_app() -> Flask:
    app = Flask(__name__)

    @app.after_request
    def secure_headers(resp):
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers.pop("Server", None)
        return resp

    @app.get("/")
    def root():
        return jsonify(service="clean-reference-api", version="1.0")

    @app.get("/products")
    def products():
        # public search; reflects into JSON only, and still encodes defensively
        q = request.args.get("q", "")
        return jsonify(query=html.escape(q), results=[])

    @app.get("/users/<int:uid>")
    def get_user(uid):
        token = request.headers.get("Authorization", "")
        owner = TOKENS.get(token)
        if owner is None:
            return jsonify(error="unauthenticated"), 401
        user = USERS.get(uid)
        if not user:
            return jsonify(error="not found"), 404
        if user["owner"] != owner:
            return jsonify(error="forbidden"), 403   # per-object check
        return jsonify(id=uid, name=user["name"], email=user["email"])

    @app.get("/search")
    def search():
        # validates input; rejects junk with a clean 400, never leaks internals
        uid = request.args.get("id", "")
        if not uid.isdigit():
            return jsonify(error="id must be numeric"), 400
        return jsonify(id=int(uid), matches=[])

    @app.post("/login")
    def login():
        resp = jsonify(ok=True)
        # properly flagged cookie
        resp.headers["Set-Cookie"] = (
            "session=opaque; Path=/; HttpOnly; Secure; SameSite=Strict")
        return resp

    @app.errorhandler(500)
    def on_500(_e):  # pragma: no cover - generic handler
        return jsonify(error="internal error"), 500

    return app


if __name__ == "__main__":
    import sys
    from werkzeug.serving import WSGIRequestHandler, make_server

    # Production servers strip the Server banner; do the same so the control is
    # genuinely hardened (no information-disclosure header).
    WSGIRequestHandler.server_version = "secure"
    WSGIRequestHandler.sys_version = ""

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5090
    make_server("127.0.0.1", port, create_app(), threaded=True).serve_forever()
