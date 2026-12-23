# APIFUZZLITE — Scan Report

**Target:** `http://127.0.0.1:4280/`  
**Generated:** 2026-12-23 14:20 UTC  
**Endpoints discovered:** 4 · **Requests sent:** 92 · **Duration:** 0.2s · **Throughput:** 438.1 req/s

## Summary

| Severity | Count |
|----------|------:|
| 🔴 Critical | 1 |
| 🟠 High | 1 |
| 🟡 Medium | 3 |
| 🔵 Low | 1 |
| ⚪ Info | 1 |
| **Total** | **7** |

## Findings

### 🔴 Critical (1)

#### SQL Injection (error-based)

- **ID:** `8dc07e5562a1`
- **Endpoint:** `GET /vulnerabilities/sqli/`
- **Parameter / object:** `id`
- **Detector:** `sqli` · **Confidence:** firm
- **CWE:** CWE-89
- **OWASP API:** API8:2023 Security Misconfiguration / Injection
- **Evidence:** Payload "'" elicited a database error (HTTP 200); matched signature: 'mysqli_sql_exception'
- **Remediation:** Use parameterised queries / prepared statements for all database access and never concatenate user input into SQL. Disable verbose DB errors in production.

<details><summary>Reproducing request</summary>

```bash
curl -i -X GET 'http://127.0.0.1:4280/vulnerabilities/sqli/?Submit=Submit&id=%27'
```
Response: HTTP `200` in `4ms`
</details>

### 🟠 High (1)

#### Reflected Cross-Site Scripting (XSS)

- **ID:** `e84b27596bf7`
- **Endpoint:** `GET /vulnerabilities/xss_r/`
- **Parameter / object:** `name`
- **Detector:** `xss` · **Confidence:** firm
- **CWE:** CWE-79
- **OWASP API:** API8:2023 Security Misconfiguration
- **Evidence:** Payload reflected unencoded in an HTML response (Content-Type: text/html;charset=utf-8). Marker: apifzl_71b4f725
- **Remediation:** Contextually output-encode user input (HTML entity encoding for element content, attribute encoding in attributes) and apply a restrictive Content-Security-Policy as defence in depth.

<details><summary>Reproducing request</summary>

```bash
curl -i -X GET 'http://127.0.0.1:4280/vulnerabilities/xss_r/?name=%3Cscript%3Eapifzl_71b4f725%3D1%3C%2Fscript%3E'
```
Response: HTTP `200` in `2ms`
</details>

### 🟡 Medium (3)

#### Insecure cookie flags

- **ID:** `840a1f4b31a2`
- **Endpoint:** `GET /vulnerabilities/sqli/`
- **Parameter / object:** `security`
- **Detector:** `headers` · **Confidence:** firm
- **CWE:** CWE-1004
- **OWASP API:** API8:2023 Security Misconfiguration
- **Evidence:** Cookie 'security' is set without: HttpOnly, SameSite
- **Remediation:** Set HttpOnly on session cookies, Secure on all cookies over HTTPS, and an explicit SameSite attribute (Lax or Strict).

<details><summary>Reproducing request</summary>

```bash
curl -i -X GET 'http://127.0.0.1:4280/vulnerabilities/sqli/'
```
Response: HTTP `302` in `2ms`
</details>

#### Insecure cookie flags

- **ID:** `afc031ef9f80`
- **Endpoint:** `GET /vulnerabilities/sqli/`
- **Parameter / object:** `PHPSESSID`
- **Detector:** `headers` · **Confidence:** firm
- **CWE:** CWE-1004
- **OWASP API:** API8:2023 Security Misconfiguration
- **Evidence:** Cookie 'PHPSESSID' is set without: HttpOnly, SameSite
- **Remediation:** Set HttpOnly on session cookies, Secure on all cookies over HTTPS, and an explicit SameSite attribute (Lax or Strict).

<details><summary>Reproducing request</summary>

```bash
curl -i -X GET 'http://127.0.0.1:4280/vulnerabilities/sqli/'
```
Response: HTTP `302` in `2ms`
</details>

#### Verbose error / stack-trace leakage

- **ID:** `83b211dd315a`
- **Endpoint:** `GET /vulnerabilities/sqli/`
- **Parameter / object:** `id`
- **Detector:** `stacktrace` · **Confidence:** firm
- **CWE:** CWE-209
- **OWASP API:** API8:2023 Security Misconfiguration
- **Evidence:** Input "'" produced HTTP 200 with an internal error signature: 'Stack trace:'
- **Remediation:** Return generic error responses to clients, log details server-side only, and disable debug/stack-trace output in production.

<details><summary>Reproducing request</summary>

```bash
curl -i -X GET 'http://127.0.0.1:4280/vulnerabilities/sqli/?Submit=Submit&id=%27'
```
Response: HTTP `200` in `1ms`
</details>

### 🔵 Low (1)

#### Missing security headers

- **ID:** `e033479e8a86`
- **Endpoint:** `GET /vulnerabilities/sqli/`
- **Detector:** `headers` · **Confidence:** firm
- **CWE:** CWE-693
- **OWASP API:** API8:2023 Security Misconfiguration
- **Evidence:** Response is missing: Content-Security-Policy, X-Content-Type-Options, X-Frame-Options, Referrer-Policy
- **Remediation:** Define a CSP to constrain script/style sources.; Set 'X-Content-Type-Options: nosniff'.; Set 'X-Frame-Options: DENY' or a frame-ancestors CSP.; Set a Referrer-Policy such as 'no-referrer'.

<details><summary>Reproducing request</summary>

```bash
curl -i -X GET 'http://127.0.0.1:4280/vulnerabilities/sqli/'
```
Response: HTTP `302` in `2ms`
</details>

### ⚪ Info (1)

#### Information disclosure via response headers

- **ID:** `531d642adfcc`
- **Endpoint:** `GET /vulnerabilities/sqli/`
- **Detector:** `headers` · **Confidence:** firm
- **CWE:** CWE-200
- **OWASP API:** API8:2023 Security Misconfiguration
- **Evidence:** Server exposes implementation details: x-powered-by: PHP/8.3.6
- **Remediation:** Remove or obfuscate Server / X-Powered-By headers.

<details><summary>Reproducing request</summary>

```bash
curl -i -X GET 'http://127.0.0.1:4280/vulnerabilities/sqli/'
```
Response: HTTP `302` in `2ms`
</details>
