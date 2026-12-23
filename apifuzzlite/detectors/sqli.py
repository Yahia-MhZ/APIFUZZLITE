"""SQL injection detector: error-based and time-based.

* **Error-based** sends syntax-breaking payloads and looks for database error
  signatures in the response (and/or a transition to HTTP 500). This is the
  highest-confidence, lowest-noise signal.
* **Time-based** is a fallback for blind cases: it first establishes a baseline
  latency, then injects a DB-specific delay payload and confirms the response
  slows by a clear margin on repeat, so a single slow response (jitter) does not
  trigger a false positive.

The time-based check is gated behind ``--time-based`` because it is slower; the
error-based check always runs.
"""
from __future__ import annotations

from statistics import median
from typing import Iterable, List

from ..models import Endpoint, Finding, Severity
from ..payloads import (SQLI_ERROR_PAYLOADS, SQL_ERROR_SIGNATURES,
                        sqli_time_payloads)
from .base import Detector


class SQLiDetector(Detector):
    name = "sqli"
    description = "Error-based and (optional) time-based SQL injection"

    def run(self, endpoint: Endpoint) -> Iterable[Finding]:
        time_based = self.options.get("time_based", False)
        delay = int(self.options.get("sqli_delay", 5))

        for param in self.injectable_params(endpoint):
            found = False
            # --- error-based ---------------------------------------------
            for payload in SQLI_ERROR_PAYLOADS:
                ex = self.engine.send_with_injection(
                    endpoint.method, endpoint.path, param.location, param.name,
                    payload,
                    base_params=self.base_params(endpoint),
                    base_body=self.base_body(endpoint),
                )
                if ex.status_code == 0:
                    continue
                body = ex.response_snippet
                sig = next((s.pattern for s in SQL_ERROR_SIGNATURES if s.search(body)), None)
                if sig:
                    found = True
                    yield Finding(
                        detector=self.name,
                        name="SQL Injection (error-based)",
                        severity=Severity.CRITICAL,
                        endpoint=endpoint.key,
                        parameter=param.name,
                        evidence=(
                            f"Payload {payload!r} elicited a database error "
                            f"(HTTP {ex.status_code}); matched signature: {sig!r}"
                        ),
                        remediation=(
                            "Use parameterised queries / prepared statements for "
                            "all database access and never concatenate user input "
                            "into SQL. Disable verbose DB errors in production."
                        ),
                        cwe="CWE-89",
                        owasp_api="API8:2023 Security Misconfiguration / Injection",
                        confidence="firm",
                        exchange=ex,
                    )
                    break
            if found or not time_based:
                continue

            # --- time-based (blind) --------------------------------------
            baseline = self._baseline_ms(endpoint, param)
            if baseline is None:
                continue
            for payload in sqli_time_payloads(delay):
                ex = self.engine.send_with_injection(
                    endpoint.method, endpoint.path, param.location, param.name,
                    payload,
                    base_params=self.base_params(endpoint),
                    base_body=self.base_body(endpoint),
                )
                if ex.status_code == 0:
                    continue
                threshold = baseline + delay * 1000 * 0.6
                if ex.elapsed_ms >= threshold:
                    # confirm with a repeat to defeat one-off jitter
                    confirm = self.engine.send_with_injection(
                        endpoint.method, endpoint.path, param.location, param.name,
                        payload,
                        base_params=self.base_params(endpoint),
                        base_body=self.base_body(endpoint),
                    )
                    if confirm.elapsed_ms >= threshold:
                        yield Finding(
                            detector=self.name,
                            name="SQL Injection (time-based blind)",
                            severity=Severity.CRITICAL,
                            endpoint=endpoint.key,
                            parameter=param.name,
                            evidence=(
                                f"Injected delay payload raised response time to "
                                f"{ex.elapsed_ms:.0f}ms / {confirm.elapsed_ms:.0f}ms "
                                f"vs baseline {baseline:.0f}ms (threshold "
                                f"{threshold:.0f}ms)."
                            ),
                            remediation=(
                                "Use parameterised queries / prepared statements. "
                                "Blind injection is exploitable even without error "
                                "output."
                            ),
                            cwe="CWE-89",
                            owasp_api="API8:2023 Injection",
                            confidence="firm",
                            exchange=ex,
                        )
                        break

    def _baseline_ms(self, endpoint, param) -> float | None:
        samples: List[float] = []
        for _ in range(3):
            ex = self.engine.send_with_injection(
                endpoint.method, endpoint.path, param.location, param.name,
                "1",
                base_params=self.base_params(endpoint),
                base_body=self.base_body(endpoint),
            )
            if ex.status_code == 0:
                return None
            samples.append(ex.elapsed_ms)
        return median(samples) if samples else None
