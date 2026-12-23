"""Unhandled-error / verbose stack-trace leak detector.

Sends malformed values (type confusion, overflow-ish integers, null bytes,
traversal strings) and flags responses that either return HTTP 500 **and**
contain a framework/language stack trace, or expose a verbose error page on any
status. Leaking internals (file paths, library versions, SQL, ORM internals)
helps an attacker and is an OWASP API misconfiguration issue in its own right.
"""
from __future__ import annotations

from typing import Iterable

from ..models import Endpoint, Finding, Severity
from ..payloads import STACKTRACE_PROBES, STACKTRACE_SIGNATURES
from .base import Detector


class StackTraceDetector(Detector):
    name = "stacktrace"
    description = "Verbose error / stack-trace information leakage"

    def run(self, endpoint: Endpoint) -> Iterable[Finding]:
        targets = self.injectable_params(endpoint)
        # If the endpoint declares no params, still probe the raw path once.
        if not targets:
            for ex in [self.engine.request(endpoint.method, endpoint.path)]:
                f = self._inspect(endpoint, None, "<baseline>", ex)
                if f:
                    yield f
            return

        for param in targets:
            for probe in STACKTRACE_PROBES:
                ex = self.engine.send_with_injection(
                    endpoint.method, endpoint.path, param.location, param.name,
                    probe,
                    base_params=self.base_params(endpoint),
                    base_body=self.base_body(endpoint),
                )
                f = self._inspect(endpoint, param.name, probe, ex)
                if f:
                    yield f
                    break  # one per parameter

    def _inspect(self, endpoint, param_name, probe, ex) -> Finding | None:
        if ex.status_code == 0:
            return None
        body = ex.response_snippet
        sig = next((s.pattern for s in STACKTRACE_SIGNATURES if s.search(body)), None)
        is_500 = ex.status_code >= 500
        if not sig and not is_500:
            return None
        if sig:
            severity = Severity.MEDIUM
            evidence = (
                f"Input {probe!r} produced HTTP {ex.status_code} with an "
                f"internal error signature: {sig!r}"
            )
        else:
            # 500 with no recognisable trace: lower-confidence robustness bug
            severity = Severity.LOW
            evidence = (
                f"Input {probe!r} produced an unhandled HTTP {ex.status_code} "
                f"(no sanitised error response)."
            )
        return Finding(
            detector=self.name,
            name="Verbose error / stack-trace leakage",
            severity=severity,
            endpoint=endpoint.key,
            parameter=param_name,
            evidence=evidence,
            remediation=(
                "Return generic error responses to clients, log details server-"
                "side only, and disable debug/stack-trace output in production."
            ),
            cwe="CWE-209",
            owasp_api="API8:2023 Security Misconfiguration",
            confidence="firm" if sig else "tentative",
            exchange=ex,
        )
