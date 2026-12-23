"""HTTP fuzzing engine.

A thin wrapper over ``requests.Session`` that every detector shares. It is
responsible for the mechanical concerns of fuzzing so the detectors can focus
purely on *what* to send and *how* to interpret the answer:

* a persistent session with a recognisable User-Agent,
* a global rate limit (requests/second) so staging targets are not flooded,
* bounded timeouts and a small retry budget for transient network errors,
* accurate wall-clock timing of each request (needed by the time-based SQLi
  detector),
* optional bearer-token / cookie / header authentication contexts, including a
  second "other user" context used by the IDOR module,
* capture of every request/response into an :class:`HttpExchange` so findings
  are reproducible.

The engine keeps a counter of how many requests it has sent; the scanner reads
this for the throughput metric.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urljoin, urlencode, urlsplit, urlunsplit, parse_qsl

import requests

from .models import HttpExchange, Location

DEFAULT_UA = "APIFUZZLITE/1.0 (+https://github.com/Yahia-MhZ/APIFUZZLITE)"
SNIPPET_LIMIT = 4000  # chars of response body retained for evidence matching


@dataclass
class AuthContext:
    """Credentials for one identity the scanner can act as."""

    name: str = "anonymous"
    bearer: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)

    def apply(self, headers: Dict[str, str], cookies: Dict[str, str]) -> None:
        if self.bearer:
            headers["Authorization"] = f"Bearer {self.bearer}"
        headers.update(self.headers)
        cookies.update(self.cookies)


class HttpEngine:
    def __init__(
        self,
        base_url: str,
        rate_limit: float = 20.0,
        timeout: float = 10.0,
        retries: int = 1,
        verify_tls: bool = True,
        default_headers: Optional[Dict[str, str]] = None,
        auth: Optional[AuthContext] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/") + "/"
        self.timeout = timeout
        self.retries = max(0, retries)
        self.verify_tls = verify_tls
        self.auth = auth or AuthContext()
        self._min_interval = 1.0 / rate_limit if rate_limit > 0 else 0.0
        self._last_sent = 0.0
        self.requests_sent = 0
        self.errors = 0

        self.session = requests.Session()
        self.session.headers["User-Agent"] = DEFAULT_UA
        self.session.headers["Accept"] = "*/*"
        if default_headers:
            self.session.headers.update(default_headers)
        # Do NOT persist response cookies in the shared jar. Each request must
        # carry only the cookies we pass explicitly (from its AuthContext), so
        # that an unauthenticated probe cannot overwrite an authenticated
        # session cookie, and so identities never bleed across requests (which
        # would corrupt the IDOR cross-user replay in particular).
        from http.cookiejar import DefaultCookiePolicy
        self.session.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))

    # -- url helpers ---------------------------------------------------------
    def resolve(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return urljoin(self.base_url, path.lstrip("/"))

    @staticmethod
    def set_query_param(url: str, name: str, value: str) -> str:
        """Return ``url`` with query parameter ``name`` set to ``value``."""
        parts = urlsplit(url)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        q[name] = value
        new_query = urlencode(q)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, parts.fragment))

    # -- throttle ------------------------------------------------------------
    def _throttle(self) -> None:
        if self._min_interval <= 0:
            return
        now = time.monotonic()
        wait = self._min_interval - (now - self._last_sent)
        if wait > 0:
            time.sleep(wait)
        self._last_sent = time.monotonic()

    # -- core request --------------------------------------------------------
    def request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Any] = None,
        data: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        auth: Optional[AuthContext] = None,
        allow_redirects: bool = False,
    ) -> HttpExchange:
        """Send one request and return a captured :class:`HttpExchange`.

        Network errors never raise: they are recorded on the exchange so a
        single dead endpoint cannot abort a whole scan.
        """
        url = self.resolve(path)
        req_headers: Dict[str, str] = dict(headers or {})
        req_cookies: Dict[str, str] = dict(cookies or {})
        (auth or self.auth).apply(req_headers, req_cookies)

        body_repr: Optional[str] = None
        if json_body is not None:
            import json as _json

            body_repr = _json.dumps(json_body)
        elif data is not None:
            body_repr = data if isinstance(data, str) else urlencode(data)

        last_exc: Optional[Exception] = None
        for attempt in range(self.retries + 1):
            self._throttle()
            start = time.perf_counter()
            try:
                resp = self.session.request(
                    method.upper(),
                    url,
                    params=params,
                    json=json_body,
                    data=data,
                    headers=req_headers,
                    cookies=req_cookies or None,
                    timeout=self.timeout,
                    verify=self.verify_tls,
                    allow_redirects=allow_redirects,
                )
                elapsed = (time.perf_counter() - start) * 1000.0
                self.requests_sent += 1
                body = resp.text or ""
                return HttpExchange(
                    method=method.upper(),
                    url=resp.url,
                    request_headers=req_headers,
                    request_body=body_repr,
                    status_code=resp.status_code,
                    response_headers=dict(resp.headers),
                    response_snippet=body[:SNIPPET_LIMIT],
                    elapsed_ms=round(elapsed, 2),
                )
            except requests.RequestException as exc:  # pragma: no cover - network
                last_exc = exc
                if attempt < self.retries:
                    time.sleep(0.2 * (attempt + 1))
                    continue

        self.requests_sent += 1
        self.errors += 1
        return HttpExchange(
            method=method.upper(),
            url=url,
            request_headers=req_headers,
            request_body=body_repr,
            status_code=0,
            error=str(last_exc) if last_exc else "unknown error",
        )

    # Convenience used by detectors to inject into an arbitrary location.
    def send_with_injection(
        self,
        method: str,
        path: str,
        location: Location,
        param_name: str,
        payload: str,
        *,
        base_params: Optional[Dict[str, Any]] = None,
        base_body: Optional[Dict[str, Any]] = None,
        auth: Optional[AuthContext] = None,
    ) -> HttpExchange:
        params = dict(base_params or {})
        body = dict(base_body or {}) if base_body is not None else None
        headers: Dict[str, str] = {}
        cookies: Dict[str, str] = {}

        if location == Location.QUERY:
            params[param_name] = payload
        elif location == Location.BODY_JSON:
            body = dict(base_body or {})
            body[param_name] = payload
        elif location == Location.BODY_FORM:
            body = dict(base_body or {})
            body[param_name] = payload
        elif location == Location.HEADER:
            headers[param_name] = payload
        elif location == Location.COOKIE:
            cookies[param_name] = payload
        elif location == Location.PATH:
            path = path.replace("{" + param_name + "}", requests.utils.quote(payload, safe=""))

        json_body = body if location == Location.BODY_JSON else None
        form_body = body if location == Location.BODY_FORM else None
        return self.request(
            method,
            path,
            params=params,
            json_body=json_body,
            data=form_body,
            headers=headers,
            cookies=cookies,
            auth=auth,
        )
