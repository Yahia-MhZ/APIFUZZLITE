"""Command-line interface for APIFUZZLITE.

Usage examples
--------------
    apifuzzlite --target http://localhost:3000
    apifuzzlite --target http://localhost:3000 --spec swagger.yml --time-based
    apifuzzlite --profile profiles/dvwa.yaml
    apifuzzlite --target http://host --enable sqli,xss --out-dir reports/

The CLI is a thin layer: it resolves configuration (flags + optional YAML
profile), constructs the engine, runs the scanner and writes the reports. It
exits non-zero when findings at/above ``--fail-on`` severity are present, so it
can gate a CI pipeline.
"""
from __future__ import annotations

import argparse
import os
import sys
from typing import Dict, List, Optional

import yaml

from . import __version__
from .detectors import ALL_DETECTORS
from .http_engine import AuthContext, HttpEngine
from .models import Severity
from .reporter import dedupe, severity_counts, write_reports
from .scanner import Scanner

SEV_BY_NAME = {s.label.lower(): s for s in Severity}


def _auth_from_cfg(cfg: Optional[dict]) -> Optional[AuthContext]:
    if not cfg:
        return None
    return AuthContext(
        name=cfg.get("name", "primary"),
        bearer=cfg.get("bearer"),
        headers=cfg.get("headers", {}) or {},
        cookies=cfg.get("cookies", {}) or {},
    )


def load_profile(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="apifuzzlite",
        description="APIFUZZLITE — black-box DAST / REST API security fuzzer.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--target", help="Base URL of the running application.")
    p.add_argument("--spec", help="Path/URL to an OpenAPI or Swagger document.")
    p.add_argument("--profile", help="YAML profile file (merged under CLI flags).")
    p.add_argument("--enable", help="Comma list of detectors to run "
                   f"(available: {','.join(ALL_DETECTORS)}).")
    p.add_argument("--disable", help="Comma list of detectors to skip.")
    p.add_argument("--rate-limit", type=float, default=20.0,
                   help="Max requests per second.")
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout (s).")
    p.add_argument("--retries", type=int, default=1, help="Retries on network error.")
    p.add_argument("--time-based", action="store_true",
                   help="Enable (slower) time-based blind SQLi checks.")
    p.add_argument("--sqli-delay", type=int, default=5,
                   help="Delay in seconds used by time-based SQLi payloads.")
    p.add_argument("--extra-paths", help="Comma list of extra paths to probe "
                   "when no spec is provided.")
    p.add_argument("--insecure", action="store_true", help="Disable TLS verification.")
    p.add_argument("--out-dir", default="reports", help="Directory for reports.")
    p.add_argument("--name", default="scan", help="Base name for report files.")
    p.add_argument("--fail-on", default="high", choices=list(SEV_BY_NAME),
                   help="Exit non-zero if a finding at/above this severity exists.")
    p.add_argument("--quiet", action="store_true", help="Suppress progress output.")
    p.add_argument("--version", action="version", version=f"APIFUZZLITE {__version__}")
    return p


def _merge(args, profile: dict) -> dict:
    """CLI flags win over profile; profile fills the rest."""
    cfg = dict(profile)
    if args.target:
        cfg["target"] = args.target
    if args.spec:
        cfg["spec"] = args.spec
    cfg.setdefault("rate_limit", args.rate_limit)
    cfg.setdefault("timeout", args.timeout)
    cfg.setdefault("retries", args.retries)
    cfg.setdefault("time_based", False)
    if args.time_based:
        cfg["time_based"] = True
    cfg.setdefault("sqli_delay", args.sqli_delay)
    cfg.setdefault("verify_tls", not args.insecure)
    if args.insecure:
        cfg["verify_tls"] = False
    return cfg


def _progress(quiet: bool):
    if quiet:
        return lambda *_: None

    def show(step, total, msg):
        pct = int(step / total * 100) if total else 100
        sys.stderr.write(f"\r[{pct:3d}%] {msg[:70]:<70}")
        sys.stderr.flush()
        if step >= total:
            sys.stderr.write("\n")
    return show


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    profile = load_profile(args.profile) if args.profile else {}
    cfg = _merge(args, profile)

    target = cfg.get("target")
    if not target:
        print("error: --target (or 'target:' in a profile) is required",
              file=sys.stderr)
        return 2

    auth = _auth_from_cfg(cfg.get("auth"))
    other_auth = _auth_from_cfg(cfg.get("other_auth"))

    engine = HttpEngine(
        base_url=target,
        rate_limit=cfg.get("rate_limit", 20.0),
        timeout=cfg.get("timeout", 10.0),
        retries=cfg.get("retries", 1),
        verify_tls=cfg.get("verify_tls", True),
        default_headers=cfg.get("headers"),
        auth=auth,
    )

    # Resolve enabled detector set.
    enabled = list(ALL_DETECTORS.keys())
    if cfg.get("enable"):
        enabled = [x.strip() for x in str(cfg["enable"]).split(",")]
    if args.enable:
        enabled = [x.strip() for x in args.enable.split(",")]
    if args.disable:
        drop = {x.strip() for x in args.disable.split(",")}
        enabled = [e for e in enabled if e not in drop]

    options = {
        "time_based": cfg.get("time_based", False),
        "sqli_delay": cfg.get("sqli_delay", 5),
        "other_auth": other_auth,
        "probe_ids": cfg.get("probe_ids", ["1", "2"]),
    }

    scanner = Scanner(engine, enabled=enabled, options=options,
                      progress=_progress(args.quiet))
    extra = None
    if args.extra_paths:
        extra = [x.strip() for x in args.extra_paths.split(",")]
    elif cfg.get("extra_paths"):
        extra = cfg["extra_paths"]

    endpoints = scanner.load_endpoints(cfg.get("spec"), extra_paths=extra)
    if not args.quiet:
        print(f"APIFUZZLITE: {len(endpoints)} endpoint(s), "
              f"detectors: {', '.join(enabled)}", file=sys.stderr)

    findings, stats = scanner.scan(endpoints)

    os.makedirs(args.out_dir, exist_ok=True)
    md_path = os.path.join(args.out_dir, f"{args.name}.md")
    json_path = os.path.join(args.out_dir, f"{args.name}.json")
    meta = {
        "detectors": enabled,
        "time_based": options["time_based"],
        "rate_limit": cfg.get("rate_limit", 20.0),
        "spec": cfg.get("spec"),
    }
    write_reports(findings, stats, meta, md_path, json_path)

    deduped = dedupe(findings)
    counts = severity_counts(deduped)
    print(f"\nDone. {len(deduped)} finding(s): " +
          ", ".join(f"{k} {v}" for k, v in counts.items() if v),
          file=sys.stderr)
    print(f"Reports: {md_path}  |  {json_path}", file=sys.stderr)

    fail_sev = SEV_BY_NAME[args.fail_on]
    if any(f.severity.value >= fail_sev.value for f in deduped):
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
