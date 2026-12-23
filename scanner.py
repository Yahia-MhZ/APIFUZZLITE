"""Scan orchestration: tie the engine, parser and detectors together."""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

from .detectors import ALL_DETECTORS, Detector
from .http_engine import AuthContext, HttpEngine
from .models import Endpoint, Finding, ScanStats
from .spec_parser import discover_endpoints, parse_spec


class Scanner:
    def __init__(
        self,
        engine: HttpEngine,
        enabled: Optional[List[str]] = None,
        options: Optional[Dict] = None,
        progress=None,
    ) -> None:
        self.engine = engine
        self.options = options or {}
        self.progress = progress or (lambda *_: None)
        names = enabled or list(ALL_DETECTORS.keys())
        self.detectors: List[Detector] = [
            ALL_DETECTORS[n](engine, self.options) for n in names if n in ALL_DETECTORS
        ]

    def load_endpoints(self, spec: Optional[str], extra_paths=None) -> List[Endpoint]:
        if spec:
            eps = parse_spec(spec)
            if eps:
                return eps
        return discover_endpoints(self.engine, extra_paths=extra_paths)

    def scan(self, endpoints: List[Endpoint]) -> tuple[List[Finding], ScanStats]:
        stats = ScanStats(
            target=self.engine.base_url,
            started_at=datetime.now(timezone.utc).isoformat(),
            endpoints_discovered=len(endpoints),
        )
        start = time.perf_counter()
        findings: List[Finding] = []
        total = len(endpoints) * len(self.detectors)
        step = 0
        for ep in endpoints:
            for det in self.detectors:
                step += 1
                self.progress(step, total, f"{det.name} · {ep.key}")
                try:
                    for f in det.run(ep):
                        findings.append(f)
                except Exception as exc:  # pragma: no cover - defensive
                    stats.errors += 1
                    self.progress(step, total, f"error in {det.name}: {exc}")
        stats.duration_s = round(time.perf_counter() - start, 2)
        stats.requests_sent = self.engine.requests_sent
        stats.errors += self.engine.errors
        stats.finished_at = datetime.now(timezone.utc).isoformat()
        return findings, stats
