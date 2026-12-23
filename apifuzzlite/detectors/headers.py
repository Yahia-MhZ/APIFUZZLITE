"""Security-header and insecure-cookie detector.

A passive check: it issues one request per endpoint and inspects the response
for missing security headers, information-disclosure headers, and cookies set
without the HttpOnly / Secure / SameSite protections. It runs once per unique
host+path and is cheap, so it is always on.
"""
from __future__ import annotations

from http.cookies import SimpleCookie
from typing import Iterable, Set

from ..http_engine import AuthContext
from ..models import Endpoint, Finding, Severity
from ..payloads import SECURITY_HEADERS, LEAKY_HEADERS
from .base import Detector


class HeadersDetector(Detector):
    name = "headers"
    description = "Missing security headers and insecure cookie flags"

    def __init__(self, engine, options=None):
        super().__init__(engine, options)
        self._checked_hosts: Set[str] = set()
        # Remember (host, cookie, missing-flags) so an app-wide session cookie
        # is reported once, not on every endpoint that happens to set it.
        self._seen_cookies: Set[str] = set()

    def run(self, endpoint: Endpoint) -> Iterable[Finding]:
        # Audit headers as a *fresh anonymous* client sees them, so Set-Cookie
        # on login/landing pages is observed (an authenticated session would
        # suppress it) and the result reflects what any new visitor receives.
        ex = self.engine.request(endpoint.method, endpoint.path,
                                 auth=AuthContext(name="anonymous"))
        if ex.status_code == 0:
            return
        # normalise header keys to lowercase
        headers = {k.lower(): v for k, v in ex.response_headers.items()}
        host_is_https = ex.url.startswith("https://")

        # De-duplicate the generic header findings per host so the report is not
        # flooded with the same misconfiguration on every endpoint.
        from urllib.parse import urlsplit
        host = urlsplit(ex.url).netloc
        first_time = host not in self._checked_hosts
        if first_time:
            self._checked_hosts.add(host)

        if first_time:
            missing = []
            for key, (label, fix) in SECURITY_HEADERS.items():
                if key == "strict-transport-security" and not host_is_https:
                    continue  # HSTS only meaningful over HTTPS
                if key not in headers:
                    missing.append((label, fix))
            if missing:
                labels = ", ".join(m[0] for m in missing)
                yield Finding(
                    detector=self.name,
                    name="Missing security headers",
                    severity=Severity.LOW,
                    endpoint=endpoint.key,
                    parameter=None,
                    evidence=f"Response is missing: {labels}",
                    remediation="; ".join(sorted({m[1] for m in missing})),
                    cwe="CWE-693",
                    owasp_api="API8:2023 Security Misconfiguration",
                    confidence="firm",
                    exchange=ex,
                )

            # Only treat a Server / X-Powered-By header as disclosure when its
            # value actually reveals software or a version (a bare token like
            # "Server: secure" discloses nothing and must not be flagged).
            import re as _re
            reveal = _re.compile(
                r"\d+\.\d+|werkzeug|apache|nginx|openresty|iis|express|"
                r"php|python|node|gunicorn|jetty|tomcat|kestrel|\.net",
                _re.I)
            leaked = [h for h in LEAKY_HEADERS
                      if h in headers and reveal.search(headers[h] or "")]
            if leaked:
                detail = ", ".join(f"{h}: {headers[h]}" for h in leaked)
                yield Finding(
                    detector=self.name,
                    name="Information disclosure via response headers",
                    severity=Severity.INFO,
                    endpoint=endpoint.key,
                    parameter=None,
                    evidence=f"Server exposes implementation details: {detail}",
                    remediation="Remove or obfuscate Server / X-Powered-By headers.",
                    cwe="CWE-200",
                    owasp_api="API8:2023 Security Misconfiguration",
                    confidence="firm",
                    exchange=ex,
                )

        # Cookie flags are endpoint-specific (login endpoints set them), so this
        # is checked on every endpoint but de-duplicated by fingerprint later.
        set_cookie = ex.response_headers.get("Set-Cookie") or ex.response_headers.get("set-cookie")
        if set_cookie:
            for issue in self._cookie_issues(set_cookie, host_is_https):
                sig = f"{host}|{issue['cookie']}|{issue['evidence']}"
                if sig in self._seen_cookies:
                    continue
                self._seen_cookies.add(sig)
                yield Finding(
                    detector=self.name,
                    name="Insecure cookie flags",
                    severity=Severity.MEDIUM,
                    endpoint=endpoint.key,
                    parameter=issue["cookie"],
                    evidence=issue["evidence"],
                    remediation=(
                        "Set HttpOnly on session cookies, Secure on all cookies "
                        "over HTTPS, and an explicit SameSite attribute "
                        "(Lax or Strict)."
                    ),
                    cwe="CWE-1004",
                    owasp_api="API8:2023 Security Misconfiguration",
                    confidence="firm",
                    exchange=ex,
                )

    def _cookie_issues(self, set_cookie_header: str, https: bool):
        # requests collapses multiple Set-Cookie into one comma-joined string;
        # SimpleCookie handles the common cases we care about.
        jar = SimpleCookie()
        try:
            jar.load(set_cookie_header)
        except Exception:  # pragma: no cover - malformed header
            return
        for name, morsel in jar.items():
            missing = []
            if not morsel["httponly"]:
                missing.append("HttpOnly")
            if https and not morsel["secure"]:
                missing.append("Secure")
            if not morsel["samesite"]:
                missing.append("SameSite")
            if missing:
                yield {
                    "cookie": name,
                    "evidence": f"Cookie '{name}' is set without: {', '.join(missing)}",
                }
