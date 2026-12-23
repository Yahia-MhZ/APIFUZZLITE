"""Reflected Cross-Site Scripting detector.

Strategy: for each injectable parameter, send a payload containing a unique
nonce inside an HTML-breaking context. A finding is raised only when the
payload is reflected **verbatim and unencoded** in a response whose content
type is HTML-ish, which rules out JSON APIs that echo the value as data (where
it cannot execute) and endpoints that HTML-encode the reflection.
"""
from __future__ import annotations

import html
import os
from typing import Iterable

from ..models import Endpoint, Finding, Severity, Location
from ..payloads import xss_payloads
from .base import Detector


class XSSDetector(Detector):
    name = "xss"
    description = "Reflected XSS via unencoded parameter reflection"

    def run(self, endpoint: Endpoint) -> Iterable[Finding]:
        for param in self.injectable_params(endpoint):
            nonce = os.urandom(4).hex()
            for payload in xss_payloads(nonce):
                ex = self.engine.send_with_injection(
                    endpoint.method, endpoint.path, param.location, param.name,
                    payload,
                    base_params=self.base_params(endpoint),
                    base_body=self.base_body(endpoint),
                )
                if ex.status_code == 0:
                    continue
                body = ex.response_snippet
                ctype = ex.response_headers.get("Content-Type", "").lower()
                is_htmlish = ("html" in ctype) or ("<html" in body.lower()) or (ctype == "")
                # Reflected unencoded?
                reflected_raw = payload in body
                reflected_encoded = html.escape(payload) in body
                if reflected_raw and not reflected_encoded and is_htmlish:
                    yield Finding(
                        detector=self.name,
                        name="Reflected Cross-Site Scripting (XSS)",
                        severity=Severity.HIGH,
                        endpoint=endpoint.key,
                        parameter=param.name,
                        evidence=(
                            f"Payload reflected unencoded in an HTML response "
                            f"(Content-Type: {ctype or 'unspecified'}). "
                            f"Marker: apifzl_{nonce}"
                        ),
                        remediation=(
                            "Contextually output-encode user input (HTML entity "
                            "encoding for element content, attribute encoding in "
                            "attributes) and apply a restrictive Content-Security-"
                            "Policy as defence in depth."
                        ),
                        cwe="CWE-79",
                        owasp_api="API8:2023 Security Misconfiguration",
                        confidence="firm",
                        exchange=ex,
                    )
                    break  # one finding per parameter is enough
