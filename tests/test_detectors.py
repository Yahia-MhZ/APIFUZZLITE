"""True-positive and true-negative tests for each detector against the mock."""
from __future__ import annotations

from apifuzzlite.models import Endpoint, Parameter, Location
from apifuzzlite.detectors import (XSSDetector, SQLiDetector, StackTraceDetector,
                                   HeadersDetector, IDORDetector)
from apifuzzlite.http_engine import AuthContext


def _q(name="q"):
    return [Parameter(name, Location.QUERY)]


# -- XSS --------------------------------------------------------------------
def test_xss_true_positive(engine):
    ep = Endpoint("GET", "/vuln/xss", parameters=_q())
    findings = list(XSSDetector(engine).run(ep))
    assert any(f.detector == "xss" for f in findings)


def test_xss_true_negative_on_json(engine):
    ep = Endpoint("GET", "/safe/echo", parameters=_q())
    findings = list(XSSDetector(engine).run(ep))
    assert findings == []


# -- SQLi -------------------------------------------------------------------
def test_sqli_error_based_true_positive(engine):
    ep = Endpoint("GET", "/vuln/sqli", parameters=_q("id"))
    findings = list(SQLiDetector(engine).run(ep))
    assert any("SQL Injection" in f.name for f in findings)
    assert findings[0].severity.label == "Critical"


def test_sqli_true_negative(engine):
    ep = Endpoint("GET", "/safe/user", parameters=_q("id"))
    findings = list(SQLiDetector(engine).run(ep))
    assert findings == []


# -- stack trace ------------------------------------------------------------
def test_stacktrace_on_500(engine):
    ep = Endpoint("GET", "/vuln/crash", parameters=_q("n"))
    findings = list(StackTraceDetector(engine).run(ep))
    assert any(f.detector == "stacktrace" for f in findings)


# -- headers & cookies ------------------------------------------------------
def test_insecure_cookie_detected(engine):
    ep = Endpoint("GET", "/vuln/login")
    findings = list(HeadersDetector(engine).run(ep))
    assert any(f.name == "Insecure cookie flags" for f in findings)


def test_missing_headers_detected(engine):
    ep = Endpoint("GET", "/vuln/login")
    findings = list(HeadersDetector(engine).run(ep))
    assert any(f.name == "Missing security headers" for f in findings)


def test_hardened_headers_clean(engine):
    # fresh detector so per-host dedupe does not hide the result
    ep = Endpoint("GET", "/safe/home")
    findings = list(HeadersDetector(engine).run(ep))
    assert not any(f.name == "Missing security headers" for f in findings)


# -- IDOR -------------------------------------------------------------------
def test_idor_cross_user_true_positive(engine):
    # alice is primary, bob is the second identity; both can read doc 1
    ep = Endpoint("GET", "/vuln/docs/{doc_id}")
    engine.auth = AuthContext(name="alice", bearer="alice-tok")
    other = AuthContext(name="bob", bearer="bob-tok")
    det = IDORDetector(engine, {"probe_ids": ["1", "2"], "other_auth": other})
    findings = list(det.run(ep))
    assert any(f.detector == "idor" and f.confidence == "firm" for f in findings)
    assert findings[0].severity.label == "High"


def test_idor_enumeration_fallback(engine):
    # no second identity: distinct protected objects readable by one user
    ep = Endpoint("GET", "/vuln/docs/{doc_id}")
    engine.auth = AuthContext(name="alice", bearer="alice-tok")
    det = IDORDetector(engine, {"probe_ids": ["1", "2"]})
    findings = list(det.run(ep))
    assert any(f.detector == "idor" for f in findings)


def test_idor_true_negative_when_enforced(engine):
    ep = Endpoint("GET", "/safe/docs/{doc_id}")
    engine.auth = AuthContext(name="alice", bearer="alice-tok")
    other = AuthContext(name="bob", bearer="bob-tok")
    det = IDORDetector(engine, {"probe_ids": ["1", "2"], "other_auth": other})
    findings = list(det.run(ep))
    assert findings == []


def test_idor_no_false_positive_on_public(engine):
    # public resource: anonymous already gets 200 -> must be skipped
    ep = Endpoint("GET", "/public/items/{item_id}")
    engine.auth = AuthContext(name="alice", bearer="alice-tok")
    other = AuthContext(name="bob", bearer="bob-tok")
    det = IDORDetector(engine, {"probe_ids": ["1", "2"], "other_auth": other})
    findings = list(det.run(ep))
    assert findings == []
