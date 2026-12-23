"""A tiny Flask app used by the test suite as a controllable target.

It exposes both deliberately vulnerable routes and safe routes so the detectors
can be validated for true positives *and* true negatives (no false alarms on
the hardened endpoints). It is started on an ephemeral port by the pytest
fixture in ``conftest.py``.
"""
from __future__ import annotations

from flask import Flask, Response, jsonify, request


def create_app() -> Flask:
    app = Flask(__name__)

    # --- VULNERABLE: reflected XSS (echoes raw input into HTML) -----------
    @app.get("/vuln/xss")
    def vuln_xss():
        q = request.args.get("q", "")
        return Response(f"<html><body>Results for {q}</body></html>",
                        mimetype="text/html")

    # --- SAFE: reflects into JSON only (not executable) -------------------
    @app.get("/safe/echo")
    def safe_echo():
        return jsonify(query=request.args.get("q", ""))

    # --- VULNERABLE: error-based SQLi (leaks a DB error on quote) ---------
    @app.get("/vuln/sqli")
    def vuln_sqli():
        uid = request.args.get("id", "")
        if "'" in uid or '"' in uid:
            return Response(
                "SQLITE_ERROR: near \"'\": syntax error",
                status=500, mimetype="text/plain")
        return jsonify(id=uid, name="Alice")

    # --- SAFE: parameterised, rejects junk cleanly ------------------------
    @app.get("/safe/user")
    def safe_user():
        uid = request.args.get("id", "")
        if not uid.isdigit():
            return jsonify(error="invalid id"), 400
        return jsonify(id=int(uid), name="Alice")

    # --- VULNERABLE: unhandled exception -> stack trace -------------------
    @app.get("/vuln/crash")
    def vuln_crash():
        val = request.args.get("n", "0")
        # intentional type error on non-numeric input, no handler
        return jsonify(result=1 / int(val))  # ZeroDivision / ValueError -> 500

    # --- VULNERABLE: BOLA — access-controlled but no ownership check ------
    # Anonymous callers are rejected (so it looks protected), but ANY valid
    # token can read ANY object regardless of who owns it. This mirrors the
    # real Juice Shop /api/Users/:id behaviour.
    DOCS = {"1": {"owner": "alice", "secret": "aaa"},
            "2": {"owner": "bob", "secret": "bbb"}}
    TOKENS = {"Bearer alice-tok": "alice", "Bearer bob-tok": "bob"}

    @app.get("/vuln/docs/<doc_id>")
    def vuln_doc(doc_id):
        token = request.headers.get("Authorization", "")
        if token not in TOKENS:
            return jsonify(error="unauthenticated"), 401
        # authenticated, but NO per-object ownership check
        return jsonify(DOCS.get(doc_id, {"error": "not found"}))

    # --- SAFE: enforces ownership via a token header ----------------------
    @app.get("/safe/docs/<doc_id>")
    def safe_doc(doc_id):
        token = request.headers.get("Authorization", "")
        owner = TOKENS.get(token)
        if owner is None:
            return jsonify(error="unauthenticated"), 401
        doc = DOCS.get(doc_id)
        if not doc:
            return jsonify(error="not found"), 404
        if owner != doc["owner"]:
            return jsonify(error="forbidden"), 403
        return jsonify(doc)

    # --- PUBLIC: legitimately returns same data to everyone (no FP) -------
    ITEMS = {"1": {"name": "Apple"}, "2": {"name": "Pear"}}

    @app.get("/public/items/<item_id>")
    def public_item(item_id):
        return jsonify(ITEMS.get(item_id, {"error": "not found"}))

    # --- Set-Cookie without flags (insecure) ------------------------------
    @app.get("/vuln/login")
    def vuln_login():
        resp = jsonify(ok=True)
        resp.headers["Set-Cookie"] = "SESSION=abc123; Path=/"
        return resp

    # --- Hardened headers endpoint (no missing headers, flagged cookie) ---
    @app.get("/safe/home")
    def safe_home():
        resp = jsonify(ok=True)
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    return app


if __name__ == "__main__":  # pragma: no cover
    create_app().run(port=5055)
