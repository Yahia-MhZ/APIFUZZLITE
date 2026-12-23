"""Broken Object-Level Authorization (IDOR / BOLA) detector — auth replay.

Implements the authentication-replay idea from the project goals: compare
responses to the *same* object-scoped request made as different principals.

False-positive control is the hard part of black-box BOLA detection: a public
resource (e.g. a product catalogue) legitimately returns the same body to
everyone and must **not** be reported. The detector therefore first establishes
an *anonymous baseline*:

* If an unauthenticated client can already read the object (HTTP 2xx), the
  resource is public — the endpoint is skipped entirely, no finding.
* Only when anonymous access is **denied** (401/403) is the object treated as
  access-controlled, i.e. something that *should* be protected per-object.

Given a protected object that the primary user can read, a finding is raised
when either:

1. **Cross-user replay (firm, HIGH):** a *different* authenticated user can read
   the primary user's object with a near-identical body. This needs a second
   identity (``other_auth``) and is the strongest BOLA signal.
2. **Enumeration (tentative, MEDIUM):** with no second identity available, the
   primary user can read several *distinct* protected objects by changing the
   id, which strongly suggests missing per-object ownership checks.

Only GET endpoints are replayed (reads), so the scan never mutates state.
"""
from __future__ import annotations

import re
from difflib import SequenceMatcher
from typing import Iterable, List, Optional, Tuple

from ..http_engine import AuthContext
from ..models import Endpoint, Finding, HttpExchange, Severity
from .base import Detector

ID_SEGMENT = re.compile(r"/(\{[^/}]+\}|:[^/]+|\d+|[0-9a-fA-F-]{8,})(?=/|$)")


class IDORDetector(Detector):
    name = "idor"
    description = "Broken object-level authorization via auth replay"

    def __init__(self, engine, options=None):
        super().__init__(engine, options)
        self.other_auth: Optional[AuthContext] = (options or {}).get("other_auth")
        self.probe_ids: List[str] = list((options or {}).get("probe_ids", ["1", "2"]))

    def _id_paths(self, endpoint: Endpoint) -> List[str]:
        if not ID_SEGMENT.search(endpoint.path):
            return []
        return [ID_SEGMENT.sub(f"/{pid}", endpoint.path, count=1) for pid in self.probe_ids]

    def run(self, endpoint: Endpoint) -> Iterable[Finding]:
        if endpoint.method.upper() != "GET":
            return
        id_paths = self._id_paths(endpoint)
        if not id_paths:
            return

        # --- anonymous baseline: is this resource access-controlled? ------
        anon_first = self.engine.request("GET", id_paths[0], auth=AuthContext(name="anonymous"))
        if 200 <= anon_first.status_code < 300:
            return  # public resource; not a BOLA candidate -> no false positive
        if anon_first.status_code == 0:
            return

        # --- gather the primary user's successful reads -------------------
        primary_hits: List[Tuple[str, HttpExchange]] = []
        for path in id_paths:
            ex = self.engine.request("GET", path, auth=self.engine.auth)
            if 200 <= ex.status_code < 300 and len(ex.response_snippet.strip()) >= 2:
                primary_hits.append((path, ex))
        if not primary_hits:
            return

        # --- 1) cross-user replay (strongest) -----------------------------
        if self.other_auth:
            for path, primary in primary_hits:
                other = self.engine.request("GET", path, auth=self.other_auth)
                if not (200 <= other.status_code < 300):
                    continue
                ratio = SequenceMatcher(None, primary.response_snippet.strip(),
                                        other.response_snippet.strip()).ratio()
                if ratio >= 0.85:
                    yield Finding(
                        detector=self.name,
                        name="Broken Object-Level Authorization (IDOR/BOLA)",
                        severity=Severity.HIGH,
                        endpoint=endpoint.key,
                        parameter=path,
                        evidence=(
                            f"Object at {path} is access-controlled "
                            f"(anonymous -> HTTP {anon_first.status_code}) yet is "
                            f"readable by a second authenticated user "
                            f"({self.other_auth.name}) with a near-identical body "
                            f"(similarity {ratio:.0%}). Per-object ownership is not "
                            f"enforced."
                        ),
                        remediation=(
                            "Enforce per-request authorization comparing the "
                            "authenticated principal against the owner of the "
                            "referenced object; never rely on id secrecy."
                        ),
                        cwe="CWE-639",
                        owasp_api="API1:2023 Broken Object Level Authorization",
                        confidence="firm",
                        exchange=other,
                    )
                    return  # one BOLA finding per endpoint is enough
            return

        # --- 2) enumeration fallback (no second identity) -----------------
        distinct = self._distinct_objects([ex for _, ex in primary_hits])
        if distinct >= 2:
            path, ex = primary_hits[0]
            yield Finding(
                detector=self.name,
                name="Possible Broken Object-Level Authorization (enumeration)",
                severity=Severity.MEDIUM,
                endpoint=endpoint.key,
                parameter=endpoint.path,
                evidence=(
                    f"Endpoint is access-controlled (anonymous -> HTTP "
                    f"{anon_first.status_code}) but the authenticated user can "
                    f"read {distinct} distinct objects by changing the id "
                    f"({', '.join(p for p, _ in primary_hits[:5])}). This suggests "
                    f"missing per-object ownership checks. Supply a second user "
                    f"(other_auth) to confirm cross-user access."
                ),
                remediation=(
                    "Verify the authenticated principal owns or may access each "
                    "referenced object on every request."
                ),
                cwe="CWE-639",
                owasp_api="API1:2023 Broken Object Level Authorization",
                confidence="tentative",
                exchange=ex,
            )

    @staticmethod
    def _distinct_objects(exchanges: List[HttpExchange]) -> int:
        bodies = [e.response_snippet.strip() for e in exchanges]
        unique: List[str] = []
        for b in bodies:
            if all(SequenceMatcher(None, b, u).ratio() < 0.98 for u in unique):
                unique.append(b)
        return len(unique)
