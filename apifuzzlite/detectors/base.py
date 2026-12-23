"""Detector base class and shared helpers.

A detector receives the shared :class:`HttpEngine` and, for each endpoint,
yields zero or more :class:`Finding` objects. Keeping a common base lets the
scanner treat every module uniformly and lets tests exercise them in isolation.
"""
from __future__ import annotations

from typing import Iterable, List, Optional

from ..http_engine import HttpEngine
from ..models import Endpoint, Finding, Location, Parameter


class Detector:
    #: short machine name, used in reports and to enable/disable via CLI
    name: str = "base"
    #: one-line human description
    description: str = ""

    def __init__(self, engine: HttpEngine, options: Optional[dict] = None) -> None:
        self.engine = engine
        self.options = options or {}

    def run(self, endpoint: Endpoint) -> Iterable[Finding]:  # pragma: no cover
        """Yield findings for a single endpoint. Overridden by subclasses."""
        return []

    # -- helpers shared by subclasses ---------------------------------------
    def injectable_params(self, endpoint: Endpoint,
                          locations: Optional[List[Location]] = None) -> List[Parameter]:
        """Return the parameters a payload-injecting detector should target."""
        locs = set(locations or [Location.QUERY, Location.BODY_JSON,
                                 Location.BODY_FORM, Location.PATH])
        return [p for p in endpoint.parameters if p.location in locs]

    def base_body(self, endpoint: Endpoint) -> dict:
        """A copy of the endpoint body template with example values filled in."""
        if endpoint.body_template:
            return dict(endpoint.body_template)
        return {}

    def base_params(self, endpoint: Endpoint) -> dict:
        """Fill required query params with benign examples so the request is
        processed far enough to reach the parameter under test."""
        out = {}
        for p in endpoint.parameters:
            if p.location == Location.QUERY and p.required and p.example is not None:
                out[p.name] = p.example
        return out
