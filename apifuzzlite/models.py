"""Core data models shared across APIFUZZLITE.

Everything the scanner produces or consumes is represented here so that the
engine, the detectors and the reporters all speak the same language. Keeping
these as small, typed dataclasses makes the JSON report a near-direct
serialisation of the in-memory objects.
"""
from __future__ import annotations

import enum
import hashlib
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


class Severity(enum.Enum):
    """Qualitative risk rating attached to every finding.

    Ordered so that ``max`` / sorting produces the most serious item first.
    """

    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name

    @property
    def label(self) -> str:
        return self.name.capitalize()


# Where in the HTTP request a parameter lives. Detectors use this to decide
# how to inject a payload (query string vs JSON body vs header).
class Location(enum.Enum):
    QUERY = "query"
    BODY_JSON = "body_json"
    BODY_FORM = "body_form"
    HEADER = "header"
    PATH = "path"
    COOKIE = "cookie"

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.value


@dataclass
class Parameter:
    """A single injectable parameter discovered on an endpoint."""

    name: str
    location: Location
    schema_type: str = "string"
    required: bool = False
    example: Any = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "location": str(self.location),
            "schema_type": self.schema_type,
            "required": self.required,
            "example": self.example,
        }


@dataclass
class Endpoint:
    """One concrete (method, path) pair the fuzzer can target."""

    method: str
    path: str
    parameters: List[Parameter] = field(default_factory=list)
    # Template body used for requests that carry a JSON payload. Values are
    # filled from examples/schema so the request is accepted far enough to
    # reach the vulnerable code path.
    body_template: Optional[Dict[str, Any]] = None
    summary: str = ""
    requires_auth: bool = False

    @property
    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "method": self.method.upper(),
            "path": self.path,
            "summary": self.summary,
            "requires_auth": self.requires_auth,
            "parameters": [p.to_dict() for p in self.parameters],
            "body_template": self.body_template,
        }


@dataclass
class HttpExchange:
    """A request/response pair, captured so findings are reproducible."""

    method: str
    url: str
    request_headers: Dict[str, str] = field(default_factory=dict)
    request_body: Optional[str] = None
    status_code: int = 0
    response_headers: Dict[str, str] = field(default_factory=dict)
    response_snippet: str = ""
    elapsed_ms: float = 0.0
    error: Optional[str] = None

    def curl(self) -> str:
        """Render the request as a copy-pasteable curl command."""
        parts = [f"curl -i -X {self.method} '{self.url}'"]
        for k, v in self.request_headers.items():
            if k.lower() == "authorization":
                v = "<redacted-token>"
            parts.append(f"-H '{k}: {v}'")
        if self.request_body:
            body = self.request_body
            if len(body) > 2000:
                body = body[:2000] + "...<truncated>"
            parts.append(f"--data '{body}'")
        return " \\\n     ".join(parts)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["curl"] = self.curl()
        return d


@dataclass
class Finding:
    """A single confirmed (or suspected) vulnerability instance."""

    detector: str
    name: str
    severity: Severity
    endpoint: str
    parameter: Optional[str]
    evidence: str
    remediation: str
    cwe: str = ""
    owasp_api: str = ""
    confidence: str = "firm"  # firm | tentative
    exchange: Optional[HttpExchange] = None

    @property
    def fingerprint(self) -> str:
        """Stable id used to de-duplicate identical findings."""
        raw = f"{self.detector}|{self.name}|{self.endpoint}|{self.parameter}"
        return hashlib.sha1(raw.encode()).hexdigest()[:12]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.fingerprint,
            "detector": self.detector,
            "name": self.name,
            "severity": self.severity.label,
            "severity_rank": self.severity.value,
            "endpoint": self.endpoint,
            "parameter": self.parameter,
            "confidence": self.confidence,
            "cwe": self.cwe,
            "owasp_api": self.owasp_api,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "exchange": self.exchange.to_dict() if self.exchange else None,
        }


@dataclass
class ScanStats:
    """Aggregate counters captured for the evaluation / report header."""

    target: str
    started_at: str = ""
    finished_at: str = ""
    endpoints_discovered: int = 0
    requests_sent: int = 0
    duration_s: float = 0.0
    errors: int = 0

    @property
    def requests_per_second(self) -> float:
        if self.duration_s <= 0:
            return 0.0
        return round(self.requests_sent / self.duration_s, 2)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["requests_per_second"] = self.requests_per_second
        return d
