"""Payload banks and response indicators used by the detectors.

Kept in one place so test profiles and the evaluation stay reproducible, and so
reviewers can see exactly what the tool sends. Payloads are intentionally
classic and well-understood rather than evasive — the goal is reliable
detection of the common OWASP API Top 10 flaws, not WAF bypass research.
"""
from __future__ import annotations

import re
from typing import List, Pattern

# --- Reflected XSS ---------------------------------------------------------
# Each marker is unique so a reflection match cannot be a coincidence. The
# detector checks that the payload is reflected *unencoded* in an HTML context.
XSS_MARKER = "apifzl{n}"


def xss_payloads(nonce: str) -> List[str]:
    tag = f"<script>apifzl_{nonce}=1</script>"
    img = f"<img src=x onerror=apifzl_{nonce}()>"
    attr = f'"><svg/onload=apifzl_{nonce}()>'
    return [tag, img, attr]


# --- SQL injection ---------------------------------------------------------
# Error-based: payloads that tend to break SQL syntax, plus DB error signatures.
SQLI_ERROR_PAYLOADS = [
    "'",
    "\"",
    "')",
    "'))",
    "`",
    "'-- -",
    "' OR '1'='1",
    "1' ORDER BY 1000-- -",
]

SQL_ERROR_SIGNATURES: List[Pattern] = [re.compile(p, re.I) for p in [
    r"SQL syntax.*MySQL",
    r"Warning.*\bmysqli?_",
    r"mysqli_sql_exception",
    r"You have an error in your SQL syntax",
    r"unterminated quoted string",
    r"PostgreSQL.*ERROR",
    r"psql:.*ERROR",
    r"SQLITE_ERROR",
    r"SQLite3::",
    r"sqlite3.OperationalError",
    r"near \".*\": syntax error",
    r"ORA-\d{5}",
    r"Microsoft OLE DB Provider for SQL Server",
    r"Unclosed quotation mark after the character string",
    r"System\.Data\.SqlClient\.SqlException",
    r"org\.hibernate\.exception",
    r"SQLSTATE\[",
]]

# Time-based: DB-specific sleeps. The detector sends a 0s and an Ns variant and
# compares timing, so a slow-but-not-injectable endpoint is not flagged.
def sqli_time_payloads(seconds: int) -> List[str]:
    return [
        f"' AND SLEEP({seconds})-- -",               # MySQL / MariaDB
        f"'||pg_sleep({seconds})--",                  # PostgreSQL
        f"'; WAITFOR DELAY '0:0:{seconds}'--",        # MSSQL
        f"' AND 1=randomblob({seconds}00000000)-- -",  # SQLite (CPU, scales)
    ]


# --- Verbose error / stack-trace leaks -------------------------------------
# Signatures of framework stack traces and debug pages. These overlap with SQL
# errors on purpose; the stacktrace detector focuses on language/framework
# internals rather than the DB layer.
STACKTRACE_SIGNATURES: List[Pattern] = [re.compile(p, re.I) for p in [
    r"Traceback \(most recent call last\)",
    r"at [\w\.$]+\([\w]+\.java:\d+\)",
    r"\bFatal error\b.*on line \d+",
    r"Stack trace:",
    r"\.php on line \d+",
    r"Exception in thread",
    r"System\.\w+Exception",
    r"Microsoft \.NET Framework",
    r"werkzeug\.exceptions",
    r"django\.core\.exceptions",
    r"ERR_|UnhandledPromiseRejection",
    r"\bat Object\.<anonymous>\b",
    r"node_modules[\\/].*\.js:\d+",
    r"sequelize",
    r"ECONNREFUSED|ETIMEDOUT",
]]

# Payloads likely to trip unhandled exceptions: type confusion and overflow.
STACKTRACE_PROBES = [
    "'",
    "')",
    "'))",          # unbalanced parens commonly reach unhandled DB/parse errors
    "%00",
    "[]",
    "{}",
    "\uffff\ufffe",
    "-1",
    "99999999999999999999999999",
    "../../../../etc/passwd",
]


# --- Security headers ------------------------------------------------------
# name -> (human description, remediation hint)
SECURITY_HEADERS = {
    "content-security-policy": (
        "Content-Security-Policy", "Define a CSP to constrain script/style sources."),
    "x-content-type-options": (
        "X-Content-Type-Options", "Set 'X-Content-Type-Options: nosniff'."),
    "x-frame-options": (
        "X-Frame-Options", "Set 'X-Frame-Options: DENY' or a frame-ancestors CSP."),
    "strict-transport-security": (
        "Strict-Transport-Security", "Send HSTS on HTTPS responses."),
    "referrer-policy": (
        "Referrer-Policy", "Set a Referrer-Policy such as 'no-referrer'."),
}

# Headers that should NOT be present (information disclosure).
LEAKY_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]
