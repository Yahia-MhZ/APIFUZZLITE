# APIFUZZLITE — Evaluation

This document describes how APIFUZZLITE was evaluated, the ground-truth labels
used, and the measured results. The evaluation is fully reproducible with
[`run_evaluation.py`](run_evaluation.py).

## Goals

Measure the three metrics set out in the project proposal:

1. **Detection rate (recall)** — of the known, manually-verified vulnerabilities
   on intentionally-vulnerable targets, how many does the tool find?
2. **False positives** — findings on a hardened API that has no real
   vulnerabilities; any finding there is a false positive.
3. **Throughput** — requests per second sustained during a scan.

## Targets

| Target | Role | Notes |
|--------|------|-------|
| **OWASP Juice Shop** (v20.5.0) | Vulnerable | Node/Express + Sequelize/SQLite REST API |
| **DVWA** (security level: `low`) | Vulnerable | PHP + MariaDB, classic vuln pages |
| **Clean Reference API** | Negative control | Hardened Flask app ([`examples/clean_api.py`](../examples/clean_api.py)) |

The clean reference API mirrors the *shapes* of the vulnerable targets (a search
endpoint, an object-by-id endpoint, a login that sets a cookie) but does
everything correctly: parameterised access, input validation, generic error
handling, JSON (non-executable) reflection with defensive encoding, per-object
ownership checks, hardened security headers and properly-flagged cookies.

## Ground truth

Only well-established, manually-verified vulnerabilities are counted. Each is a
`(endpoint, detector)` pair that *should* fire.

**OWASP Juice Shop (5):**

| Endpoint | Class | Verification |
|----------|-------|--------------|
| `GET /rest/products/search` | SQL injection (error-based) | `?q='))` → HTTP 500 `SQLITE_ERROR: near ")"` |
| `GET /rest/products/search` | Verbose error / stack-trace leak | same 500 exposes the error page |
| `GET /api/Users/{id}` | BOLA | a regular user reads other users' records (incl. admin email) |
| `GET /rest/basket/{id}` | BOLA | a user reads another user's basket |
| (app-wide) | Missing security headers | no CSP / X-Content-Type-Options / etc. |

**DVWA, security=low (4):**

| Endpoint | Class | Verification |
|----------|-------|--------------|
| `GET /vulnerabilities/sqli/` | SQL injection (error-based) | `id=1'` → `mysqli_sql_exception` |
| `GET /vulnerabilities/sqli/` | Verbose error / stack-trace leak | PHP fatal error with file & line |
| `GET /vulnerabilities/xss_r/` | Reflected XSS | `name=<script>…</script>` reflected unencoded |
| (app-wide) | Insecure cookie flags | `PHPSESSID` / `security` set without HttpOnly / SameSite |

**Clean Reference API:** 0 expected findings (any finding = false positive).

## Method

`run_evaluation.py` builds an `HttpEngine` per target (with the appropriate
authentication context and, for Juice Shop, a second user identity for IDOR
cross-user replay), runs the full detector suite, writes the Markdown/JSON
reports, and scores the findings against the ground-truth set.

To avoid rewarding noise, extra findings on the vulnerable targets beyond the
labelled set are not counted toward recall; the false-positive metric is taken
from the hardened control, where the ground truth is unambiguously empty.

## Results

| Target | Known | Detected | Detection rate | False positives | Throughput |
|--------|:-----:|:--------:|:--------------:|:---------------:|:----------:|
| OWASP Juice Shop | 5 | 5 | **100%** | 0 | ~57 req/s* |
| DVWA | 4 | 4 | **100%** | 0 | ~350 req/s |
| Clean Reference API | 0 | — | — | **0** | ~490 req/s |
| **Overall** | **9** | **9** | **100%** | **0** | — |

\* Juice Shop throughput is lower because IDOR cross-user replay and the
SQLite-backed search are heavier per request; DVWA and the Flask control are
lighter. Scans were run unthrottled (`rate_limit=0`) on a 2-vCPU host; mean
across targets ≈ **300 req/s**.

### Why zero false positives

The two design decisions that matter most:

- **IDOR anonymous baseline.** Juice Shop's `GET /api/Products/{id}` returns the
  same body to everyone — but products are *meant* to be public, so a naive
  cross-response comparison would flag it. APIFUZZLITE first checks whether an
  anonymous client can read the object; if so, the endpoint is public and
  skipped. Only access-controlled objects (anonymous → 401/403) are candidates.
- **Cookie isolation.** The HTTP engine never persists response cookies, so an
  unauthenticated header-audit probe cannot overwrite the authenticated session
  cookie. (During development this exact bug caused an authenticated XSS check
  on DVWA to intermittently fail — fixing it is what makes results stable.)

## Sample reports

Full generated reports are in [`sample-reports/`](sample-reports/):

- [`owasp_juice_shop.md`](sample-reports/owasp_juice_shop.md)
- [`dvwa.md`](sample-reports/dvwa.md)
- [`clean_reference_api.md`](sample-reports/clean_reference_api.md)
- [`evaluation_summary.json`](sample-reports/evaluation_summary.json)

## Reproducing

```bash
# 1) Start the targets (examples; see each project's docs)
#    OWASP Juice Shop on :3000, DVWA on :4280 (security=low)
# 2) Start the clean control
python examples/clean_api.py 5090
# 3) Provide credentials the harness reads from /tmp or env:
#    /tmp/jwt_a, /tmp/jwt_b  (two Juice Shop user JWTs)
#    /tmp/dvwa_sid           (authenticated DVWA PHPSESSID, security=low)
# 4) Run
python docs/run_evaluation.py
```

The harness prints the JSON summary and writes all reports to `reports/`.
