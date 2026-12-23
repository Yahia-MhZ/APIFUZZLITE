# APIFUZZLITE — Scan Report

**Target:** `http://localhost:3000/`  
**Generated:** 2026-12-23 14:20 UTC  
**Endpoints discovered:** 5 · **Requests sent:** 28 · **Duration:** 0.5s · **Throughput:** 60.87 req/s

## Summary

| Severity | Count |
|----------|------:|
| 🔴 Critical | 1 |
| 🟠 High | 2 |
| 🟡 Medium | 0 |
| 🔵 Low | 2 |
| ⚪ Info | 0 |
| **Total** | **5** |

## Findings

### 🔴 Critical (1)

#### SQL Injection (error-based)

- **ID:** `57a467710c52`
- **Endpoint:** `GET /rest/products/search`
- **Parameter / object:** `q`
- **Detector:** `sqli` · **Confidence:** firm
- **CWE:** CWE-89
- **OWASP API:** API8:2023 Security Misconfiguration / Injection
- **Evidence:** Payload "')" elicited a database error (HTTP 500); matched signature: 'SQLITE_ERROR'
- **Remediation:** Use parameterised queries / prepared statements for all database access and never concatenate user input into SQL. Disable verbose DB errors in production.

<details><summary>Reproducing request</summary>

```bash
curl -i -X GET 'http://localhost:3000/rest/products/search?q=%27%29' \
     -H 'Authorization: <redacted-token>'
```
Response: HTTP `500` in `20ms`
</details>

### 🟠 High (2)

#### Broken Object-Level Authorization (IDOR/BOLA)

- **ID:** `1508600bafb6`
- **Endpoint:** `GET /api/Users/1`
- **Parameter / object:** `/api/Users/1`
- **Detector:** `idor` · **Confidence:** firm
- **CWE:** CWE-639
- **OWASP API:** API1:2023 Broken Object Level Authorization
- **Evidence:** Object at /api/Users/1 is access-controlled (anonymous -> HTTP 401) yet is readable by a second authenticated user (userB) with a near-identical body (similarity 100%). Per-object ownership is not enforced.
- **Remediation:** Enforce per-request authorization comparing the authenticated principal against the owner of the referenced object; never rely on id secrecy.

<details><summary>Reproducing request</summary>

```bash
curl -i -X GET 'http://localhost:3000/api/Users/1' \
     -H 'Authorization: <redacted-token>'
```
Response: HTTP `200` in `13ms`
</details>

#### Broken Object-Level Authorization (IDOR/BOLA)

- **ID:** `f25a51039579`
- **Endpoint:** `GET /rest/basket/1`
- **Parameter / object:** `/rest/basket/1`
- **Detector:** `idor` · **Confidence:** firm
- **CWE:** CWE-639
- **OWASP API:** API1:2023 Broken Object Level Authorization
- **Evidence:** Object at /rest/basket/1 is access-controlled (anonymous -> HTTP 401) yet is readable by a second authenticated user (userB) with a near-identical body (similarity 100%). Per-object ownership is not enforced.
- **Remediation:** Enforce per-request authorization comparing the authenticated principal against the owner of the referenced object; never rely on id secrecy.

<details><summary>Reproducing request</summary>

```bash
curl -i -X GET 'http://localhost:3000/rest/basket/1' \
     -H 'Authorization: <redacted-token>'
```
Response: HTTP `200` in `16ms`
</details>

### 🔵 Low (2)

#### Missing security headers

- **ID:** `882de8b239d6`
- **Endpoint:** `GET /rest/products/search`
- **Detector:** `headers` · **Confidence:** firm
- **CWE:** CWE-693
- **OWASP API:** API8:2023 Security Misconfiguration
- **Evidence:** Response is missing: Content-Security-Policy, Referrer-Policy
- **Remediation:** Define a CSP to constrain script/style sources.; Set a Referrer-Policy such as 'no-referrer'.

<details><summary>Reproducing request</summary>

```bash
curl -i -X GET 'http://localhost:3000/rest/products/search'
```
Response: HTTP `200` in `15ms`
</details>

#### Verbose error / stack-trace leakage

- **ID:** `18d66658cdd1`
- **Endpoint:** `GET /rest/products/search`
- **Parameter / object:** `q`
- **Detector:** `stacktrace` · **Confidence:** tentative
- **CWE:** CWE-209
- **OWASP API:** API8:2023 Security Misconfiguration
- **Evidence:** Input "')" produced an unhandled HTTP 500 (no sanitised error response).
- **Remediation:** Return generic error responses to clients, log details server-side only, and disable debug/stack-trace output in production.

<details><summary>Reproducing request</summary>

```bash
curl -i -X GET 'http://localhost:3000/rest/products/search?q=%27%29' \
     -H 'Authorization: <redacted-token>'
```
Response: HTTP `500` in `18ms`
</details>
