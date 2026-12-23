"""Report rendering: structured JSON and human-readable Markdown.

Both reports are generated from the same list of findings plus the scan stats,
so they never disagree. The Markdown report is designed to be readable directly
on GitHub and to drop into a PDF; the JSON report is for CI gating and tooling.
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, List

from .models import Finding, ScanStats, Severity

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                  Severity.LOW, Severity.INFO]
SEVERITY_EMOJI = {
    Severity.CRITICAL: "🔴", Severity.HIGH: "🟠", Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵", Severity.INFO: "⚪",
}


def dedupe(findings: List[Finding]) -> List[Finding]:
    seen = {}
    for f in findings:
        seen.setdefault(f.fingerprint, f)
    out = list(seen.values())
    out.sort(key=lambda f: (-f.severity.value, f.detector, f.endpoint))
    return out


def severity_counts(findings: List[Finding]) -> Dict[str, int]:
    c = Counter(f.severity for f in findings)
    return {s.label: c.get(s, 0) for s in SEVERITY_ORDER}


def build_json(findings: List[Finding], stats: ScanStats,
               meta: Dict) -> str:
    findings = dedupe(findings)
    doc = {
        "tool": "APIFUZZLITE",
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": stats.target,
        "scan": stats.to_dict(),
        "configuration": meta,
        "summary": {
            "total_findings": len(findings),
            "by_severity": severity_counts(findings),
            "by_detector": dict(Counter(f.detector for f in findings)),
        },
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(doc, indent=2)


def build_markdown(findings: List[Finding], stats: ScanStats,
                   meta: Dict) -> str:
    findings = dedupe(findings)
    counts = severity_counts(findings)
    lines: List[str] = []
    a = lines.append

    a(f"# APIFUZZLITE — Scan Report")
    a("")
    a(f"**Target:** `{stats.target}`  ")
    a(f"**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}  ")
    a(f"**Endpoints discovered:** {stats.endpoints_discovered} · "
      f"**Requests sent:** {stats.requests_sent} · "
      f"**Duration:** {stats.duration_s:.1f}s · "
      f"**Throughput:** {stats.requests_per_second} req/s")
    a("")

    # Summary table
    a("## Summary")
    a("")
    a("| Severity | Count |")
    a("|----------|------:|")
    for s in SEVERITY_ORDER:
        a(f"| {SEVERITY_EMOJI[s]} {s.label} | {counts[s.label]} |")
    a(f"| **Total** | **{len(findings)}** |")
    a("")

    if not findings:
        a("_No findings. The target passed all enabled checks._")
        return "\n".join(lines)

    # Findings grouped by severity
    a("## Findings")
    a("")
    for s in SEVERITY_ORDER:
        bucket = [f for f in findings if f.severity == s]
        if not bucket:
            continue
        a(f"### {SEVERITY_EMOJI[s]} {s.label} ({len(bucket)})")
        a("")
        for i, f in enumerate(bucket, 1):
            a(f"#### {f.name}")
            a("")
            a(f"- **ID:** `{f.fingerprint}`")
            a(f"- **Endpoint:** `{f.endpoint}`")
            if f.parameter:
                a(f"- **Parameter / object:** `{f.parameter}`")
            a(f"- **Detector:** `{f.detector}` · **Confidence:** {f.confidence}")
            if f.cwe:
                a(f"- **CWE:** {f.cwe}")
            if f.owasp_api:
                a(f"- **OWASP API:** {f.owasp_api}")
            a(f"- **Evidence:** {f.evidence}")
            a(f"- **Remediation:** {f.remediation}")
            if f.exchange:
                a("")
                a("<details><summary>Reproducing request</summary>")
                a("")
                a("```bash")
                a(f.exchange.curl())
                a("```")
                a(f"Response: HTTP `{f.exchange.status_code}` in "
                  f"`{f.exchange.elapsed_ms:.0f}ms`")
                a("</details>")
            a("")
    return "\n".join(lines)


def write_reports(findings, stats, meta, md_path: str, json_path: str) -> None:
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(build_markdown(findings, stats, meta))
    with open(json_path, "w", encoding="utf-8") as fh:
        fh.write(build_json(findings, stats, meta))
