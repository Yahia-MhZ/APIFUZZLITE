"""Tests for report rendering and de-duplication."""
from __future__ import annotations

import json

from apifuzzlite.models import Finding, Severity, ScanStats, HttpExchange
from apifuzzlite.reporter import build_json, build_markdown, dedupe


def _finding(sev=Severity.HIGH, ep="GET /x", param="q"):
    return Finding(
        detector="xss", name="Reflected XSS", severity=sev,
        endpoint=ep, parameter=param, evidence="reflected",
        remediation="encode output", cwe="CWE-79",
        exchange=HttpExchange(method="GET", url="http://t/x?q=<s>",
                              status_code=200, elapsed_ms=12.0),
    )


def _stats():
    s = ScanStats(target="http://t/", endpoints_discovered=3)
    s.requests_sent = 120
    s.duration_s = 6.0
    return s


def test_dedupe_collapses_identical():
    fs = [_finding(), _finding()]
    assert len(dedupe(fs)) == 1


def test_dedupe_orders_by_severity():
    fs = [_finding(Severity.LOW, ep="GET /a"), _finding(Severity.CRITICAL, ep="GET /b")]
    out = dedupe(fs)
    assert out[0].severity == Severity.CRITICAL


def test_json_report_is_valid_and_complete():
    doc = json.loads(build_json([_finding()], _stats(), {"detectors": ["xss"]}))
    assert doc["summary"]["total_findings"] == 1
    assert doc["summary"]["by_severity"]["High"] == 1
    assert doc["scan"]["requests_per_second"] == 20.0
    assert doc["findings"][0]["cwe"] == "CWE-79"
    assert "curl" in doc["findings"][0]["exchange"]


def test_markdown_report_has_sections():
    md = build_markdown([_finding()], _stats(), {})
    assert "# APIFUZZLITE" in md
    assert "## Summary" in md
    assert "Reflected XSS" in md
    assert "curl -i -X GET" in md


def test_markdown_empty_is_clean():
    md = build_markdown([], _stats(), {})
    assert "No findings" in md
