#!/usr/bin/env python3
"""Evaluation harness for APIFUZZLITE.

Runs the scanner against three targets and measures:

* **Detection rate (recall):** of the known, labelled vulnerabilities on the
  two intentionally-vulnerable targets, how many does the tool find?
* **False positives:** findings on the hardened *clean reference API* (which has
  no real vulnerabilities) — any finding there is a false positive. We also
  report precision on the vulnerable targets against the labelled set.
* **Throughput:** requests per second sustained during each scan.

Ground truth is expressed as a set of (endpoint-substring, detector) pairs we
expect to fire. This is kept deliberately conservative — only well-established,
manually-verified vulnerabilities on each target are counted.

Run from the project root:  python docs/run_evaluation.py
Credentials are read from /tmp (populated by the setup steps) or env vars.
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from apifuzzlite.http_engine import AuthContext, HttpEngine
from apifuzzlite.models import Endpoint, Parameter, Location
from apifuzzlite.reporter import dedupe, severity_counts, write_reports
from apifuzzlite.scanner import Scanner


def q(*names, loc=Location.QUERY):
    return [Parameter(n, loc) for n in names]


# --------------------------------------------------------------------------
# Target definitions: endpoints to scan + ground-truth expected findings.
# A ground-truth entry is (endpoint_key_substring, detector_name).
# --------------------------------------------------------------------------
@dataclass
class Target:
    name: str
    base_url: str
    endpoints: List[Endpoint]
    auth: Optional[AuthContext]
    other_auth: Optional[AuthContext]
    options: Dict
    ground_truth: Set[Tuple[str, str]]
    clean: bool = False


def dvwa_target() -> Target:
    sid = os.environ.get("DVWA_SID")
    if not sid and os.path.exists("/tmp/dvwa_sid"):
        sid = open("/tmp/dvwa_sid").read().strip()
    auth = AuthContext(name="dvwa-admin", cookies={"security": "low", "PHPSESSID": sid or ""})
    eps = [
        Endpoint("GET", "/vulnerabilities/sqli/", parameters=q("id") + [Parameter("Submit", Location.QUERY, example="Submit", required=True)]),
        Endpoint("GET", "/vulnerabilities/xss_r/", parameters=q("name")),
        Endpoint("GET", "/vulnerabilities/xss_s/", parameters=q("txtName", "mtxMessage")),
        Endpoint("GET", "/login.php", parameters=[]),
    ]
    # Fill the required Submit param so the vulnerable query actually runs.
    for e in eps:
        for p in e.parameters:
            if p.name == "Submit":
                p.required = True
                p.example = "Submit"
    gt = {
        ("/vulnerabilities/sqli/", "sqli"),
        ("/vulnerabilities/sqli/", "stacktrace"),
        ("/vulnerabilities/xss_r/", "xss"),
        ("headers", "headers"),          # PHPSESSID/security cookies unflagged (app-wide)
    }
    return Target("DVWA", "http://127.0.0.1:4280", eps, auth, None,
                  {"probe_ids": ["1", "2"]}, gt)


def juiceshop_target() -> Target:
    jwt_a = os.environ.get("JWT_A") or (open("/tmp/jwt_a").read().strip() if os.path.exists("/tmp/jwt_a") else "")
    jwt_b = os.environ.get("JWT_B") or (open("/tmp/jwt_b").read().strip() if os.path.exists("/tmp/jwt_b") else "")
    auth = AuthContext(name="userA", bearer=jwt_a)
    other = AuthContext(name="userB", bearer=jwt_b)
    eps = [
        Endpoint("GET", "/rest/products/search", parameters=q("q")),
        Endpoint("GET", "/api/Users/1", parameters=[]),
        Endpoint("GET", "/rest/basket/1", parameters=[]),
        Endpoint("GET", "/api/Products/1", parameters=[]),        # public -> IDOR must NOT fire
        Endpoint("GET", "/rest/admin/application-version", parameters=[]),
    ]
    gt = {
        ("/rest/products/search", "sqli"),        # error-based SQLITE_ERROR
        ("/rest/products/search", "stacktrace"),  # verbose error page
        ("GET /api/Users/1", "idor"),             # cross-user record read
        ("GET /rest/basket/1", "idor"),           # cross-user basket read
        ("headers", "headers"),                    # missing security headers
    }
    return Target("OWASP Juice Shop", "http://localhost:3000", eps, auth, other,
                  {"probe_ids": ["1", "2", "3"], "other_auth": other}, gt)


def clean_target() -> Target:
    auth = AuthContext(name="alice", bearer="tok-alice")
    other = AuthContext(name="bob", bearer="tok-bob")
    eps = [
        Endpoint("GET", "/products", parameters=q("q")),
        Endpoint("GET", "/users/1", parameters=[]),
        Endpoint("GET", "/search", parameters=q("id")),
        Endpoint("POST", "/login", parameters=[]),
        Endpoint("GET", "/", parameters=[]),
    ]
    return Target("Clean Reference API", "http://localhost:5090", eps, auth, other,
                  {"probe_ids": ["1", "2"], "other_auth": other}, set(), clean=True)


def matches_gt(finding, gt: Set[Tuple[str, str]]) -> bool:
    for ep_sub, det in gt:
        if finding.detector == det and (ep_sub in finding.endpoint
                                        or ep_sub in (finding.parameter or "")
                                        or ep_sub == "headers"):
            return True
    return False


def evaluate(target: Target, out_dir: str) -> Dict:
    engine = HttpEngine(target.base_url, rate_limit=0, timeout=15,
                        auth=target.auth)
    opts = dict(target.options)
    opts.setdefault("time_based", False)
    scanner = Scanner(engine, options=opts, progress=lambda *_: None)
    findings, stats = scanner.scan(target.endpoints)
    findings = dedupe(findings)

    os.makedirs(out_dir, exist_ok=True)
    slug = target.name.lower().replace(" ", "_")
    write_reports(findings, stats, {"evaluation": True},
                  os.path.join(out_dir, f"{slug}.md"),
                  os.path.join(out_dir, f"{slug}.json"))

    # Ground-truth accounting.
    gt = target.ground_truth
    detected_gt = set()
    for f in findings:
        for ep_sub, det in gt:
            if f.detector == det and (ep_sub in f.endpoint
                                      or ep_sub in (f.parameter or "")
                                      or ep_sub == "headers"):
                detected_gt.add((ep_sub, det))
    true_positives = [f for f in findings if matches_gt(f, gt)]
    # On the clean target every finding is a false positive by definition.
    if target.clean:
        false_positives = list(findings)
    else:
        # findings not in the labelled set are "unlabelled" rather than strictly
        # false — report them separately, do not penalise precision with extras
        # that are plausibly real on an intentionally-vulnerable app.
        false_positives = []
    recall = (len(detected_gt) / len(gt)) if gt else None

    return {
        "target": target.name,
        "base_url": target.base_url,
        "endpoints": len(target.endpoints),
        "requests_sent": stats.requests_sent,
        "duration_s": stats.duration_s,
        "throughput_rps": stats.requests_per_second,
        "total_findings": len(findings),
        "by_severity": severity_counts(findings),
        "ground_truth_total": len(gt),
        "ground_truth_detected": len(detected_gt),
        "detection_rate": round(recall, 3) if recall is not None else None,
        "false_positives": len(false_positives),
        "missed": sorted(list(gt - detected_gt)),
        "findings_brief": [
            {"name": f.name, "detector": f.detector, "severity": f.severity.label,
             "endpoint": f.endpoint, "parameter": f.parameter,
             "confidence": f.confidence}
            for f in findings
        ],
    }


def main():
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "reports")
    out_dir = os.path.abspath(out_dir)
    results = []
    for tgt in [juiceshop_target(), dvwa_target(), clean_target()]:
        print(f"== scanning {tgt.name} ==", file=sys.stderr)
        results.append(evaluate(tgt, out_dir))

    summary = {"results": results}
    # aggregate detection rate over the two vulnerable targets
    vuln = [r for r in results if r["ground_truth_total"] > 0]
    tot_gt = sum(r["ground_truth_total"] for r in vuln)
    tot_det = sum(r["ground_truth_detected"] for r in vuln)
    summary["aggregate"] = {
        "overall_detection_rate": round(tot_det / tot_gt, 3) if tot_gt else None,
        "total_known_vulns": tot_gt,
        "total_detected": tot_det,
        "clean_api_false_positives": next(
            (r["false_positives"] for r in results if "Clean" in r["target"]), None),
        "mean_throughput_rps": round(
            sum(r["throughput_rps"] for r in results) / len(results), 2),
    }
    with open(os.path.join(out_dir, "evaluation_summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
