# APIFUZZLITE

**Black-box DAST and REST API security fuzzer** — a lightweight, modular
command-line scanner that probes *running* web applications and REST APIs for
common runtime vulnerabilities from the OWASP API Security Top 10.

Point it at a base URL (or an OpenAPI/Swagger document), and it discovers
endpoints, sends mutated HTTP requests across query parameters, JSON bodies and
headers, and reports what it finds as structured **Markdown** and **JSON**.

> ⚠️ **Authorised testing only.** Run APIFUZZLITE exclusively against systems
> you own or have explicit written permission to test. It sends intentionally
> malformed and injection payloads.

---

## Features

| Detector | Finds | CWE | OWASP API |
|----------|-------|-----|-----------|
| `sqli` | Error-based & time-based (blind) SQL injection | CWE-89 | Injection |
| `xss` | Reflected XSS (unencoded reflection in HTML context) | CWE-79 | Misconfiguration |
| `stacktrace` | Verbose error / stack-trace information leakage | CWE-209 | API8 Misconfiguration |
| `headers` | Missing security headers & insecure cookie flags | CWE-693 / CWE-1004 | API8 Misconfiguration |
| `idor` | Broken Object-Level Authorization via auth replay | CWE-639 | API1 BOLA |

Plus:

- **OpenAPI/Swagger parser** (2.0 and 3.x) that extracts endpoints, parameters
  and builds request bodies from the declared schema/examples.
- **Spec-less discovery** that probes common REST paths when no spec is given.
- **Authentication contexts** (bearer / header / cookie), including a second
  identity used by the IDOR auth-replay engine for cross-user testing.
- **Rate limiting, timeouts and retries** so it is safe to run in lightweight
  staging pipelines.
- **Reproducible findings** — every finding carries a copy-pasteable `curl`
  command, the matched indicator, and remediation advice.
- **CI gating** — non-zero exit code when findings at/above a chosen severity
  are present (`--fail-on`).

---

## Installation

```bash
git clone https://github.com/Yahia-MhZ/APIFUZZLITE
cd APIFUZZLITE
pip install -e .            # installs the `apifuzzlite` command
# for running the test suite / examples:
pip install -e ".[test]"
```

Requires Python 3.9+. Runtime dependencies: `requests`, `PyYAML`.

---

## Quick start

```bash
# Scan a running app, discovering endpoints automatically
apifuzzlite --target http://localhost:3000

# Use an OpenAPI/Swagger document to drive the scan
apifuzzlite --target http://localhost:3000 --spec swagger.yml

# Run only specific detectors, enable blind time-based SQLi
apifuzzlite --target http://localhost:3000 --enable sqli,xss --time-based

# Drive everything from a YAML profile (auth, paths, options)
apifuzzlite --profile profiles/juiceshop.yaml

# Gate a pipeline: exit non-zero if any High+ finding exists
apifuzzlite --profile profiles/dvwa.yaml --fail-on high
```

Reports are written to `reports/<name>.md` and `reports/<name>.json`.

### Key options

```
--target URL         Base URL of the running application
--spec PATH|URL      OpenAPI / Swagger document
--profile FILE       YAML profile (CLI flags override it)
--enable a,b,c       Only run these detectors
--disable a,b,c      Skip these detectors
--time-based         Enable slower blind time-based SQLi
--rate-limit N       Max requests/second (default 20)
--extra-paths a,b    Extra paths to probe when no spec is given
--out-dir DIR        Report directory (default: reports/)
--fail-on SEV        Exit non-zero at/above this severity (default: high)
```

Run `apifuzzlite --help` for the full list.

---

## Profiles

A profile is a YAML file capturing everything about a target so scans are
repeatable. Authentication and a second identity (for IDOR) are configured here:

```yaml
target: http://localhost:3000
rate_limit: 30

auth:                      # the primary authenticated user
  name: userA
  bearer: "eyJ..."
other_auth:                # a second user, for cross-user IDOR replay
  name: userB
  bearer: "eyJ..."

probe_ids: ["1", "2", "3"] # object ids substituted into /{id} paths
```

Ready-made profiles for the evaluation targets live in [`profiles/`](profiles/):
`default.yaml`, `juiceshop.yaml`, `dvwa.yaml`.

---

## How detection works (and why it is low-noise)

- **Error-based SQLi** matches a curated set of database error signatures after
  sending syntax-breaking payloads — the highest-confidence, lowest-noise
  signal. **Time-based SQLi** establishes a latency baseline and only reports a
  delay that reproduces on a repeat request, defeating one-off network jitter.
- **Reflected XSS** fires only when a unique payload is reflected *unencoded* in
  an **HTML** response — JSON APIs that echo the value as data (where it cannot
  execute) are not flagged.
- **IDOR / BOLA** uses an *anonymous baseline*: a resource that an
  unauthenticated client can already read is treated as **public** and skipped,
  so a product catalogue is never a false positive. A finding is raised only for
  an **access-controlled** object that a *second* authenticated user (or, as a
  tentative fallback, id enumeration) can still read.
- **Headers/cookies** are audited as a fresh anonymous client sees them, and the
  `Server`/`X-Powered-By` disclosure check only fires when the value actually
  reveals software or a version.

Cookies are **isolated per request** (the HTTP engine never persists response
cookies in a shared jar), so an unauthenticated probe can never clobber an
authenticated session, and identities never bleed across the IDOR replay.

---

## Evaluation results

APIFUZZLITE was evaluated against two intentionally-vulnerable targets and one
hardened negative control. See [`docs/EVALUATION.md`](docs/EVALUATION.md) for
the full methodology, ground-truth labels and sample reports.

| Target | Known vulns | Detected | Detection rate | False positives |
|--------|:-----------:|:--------:|:--------------:|:---------------:|
| OWASP Juice Shop | 5 | 5 | **100%** | 0 |
| DVWA (security: low) | 4 | 4 | **100%** | 0 |
| Clean Reference API | 0 | — | — | **0** |
| **Overall** | **9** | **9** | **100%** | **0** |

Mean throughput across scans: **~300 requests/second** (unthrottled, 2 vCPU).

Reproduce it yourself: `python docs/run_evaluation.py` (see the evaluation doc
for how to start the targets).

---

## Testing

```bash
pip install -e ".[test]"
pytest
```

The suite (20 tests) boots a small Flask [mock target](tests/mock_target.py)
with both vulnerable and hardened routes, and asserts every detector on **true
positives and true negatives** — i.e. it verifies the scanner does *not* raise
findings on the safe endpoints.

---

## Project layout

```
apifuzzlite/
  http_engine.py     HTTP engine: session, rate limit, timing, auth, capture
  spec_parser.py     OpenAPI/Swagger parsing + spec-less discovery
  payloads.py        payload banks + response indicators
  models.py          Finding / Endpoint / Exchange data models
  reporter.py        Markdown + JSON report rendering
  scanner.py         orchestration
  detectors/         sqli, xss, stacktrace, headers, idor
  cli.py             command-line interface
profiles/            ready-made scan profiles
tests/               pytest suite + Flask mock target
examples/clean_api.py  hardened reference API (evaluation control)
docs/                EVALUATION.md, run_evaluation.py, sample reports
```

---

## Roadmap (post-assignment)

- Stateful multi-step fuzzing (chain `POST` creation → `GET`/`DELETE`).
- Headless-browser check (Playwright) for DOM-based XSS.
- GraphQL introspection and query fuzzing.

---

## License

MIT — see [LICENSE](LICENSE).

## Authors

- Mohamed EL HARCHALI
- Mehzoum Yahia El Mehdi

Team **LM9WDIN**.
