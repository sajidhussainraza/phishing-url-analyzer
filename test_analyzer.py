#!/usr/bin/env python3
"""Self-check tests for phishing_url_analyzer.py.

Runs offline with literal URLs only. No network fetching anywhere.

Run:  python3 test_analyzer.py
Exits 0 when every test passes, 1 otherwise, and prints a per-test result.
"""

import sys

from phishing_url_analyzer import analyze_url, verdict_for_score

# Each test is (name, function). A function raises AssertionError on failure.
TESTS = []


def case(name):
    def decorator(fn):
        TESTS.append((name, fn))
        return fn
    return decorator


def rules_of(result):
    return {f["rule"] for f in result["findings"]}


# --- Clean URLs -------------------------------------------------------------

@case("clean HTTPS homepage scores 0 and is clean")
def _():
    r = analyze_url("https://www.wikipedia.org/wiki/Phishing")
    assert r["verdict"] == "clean", r
    assert r["score"] == 0, r
    assert r["findings"] == [], r


@case("clean HTTPS login page is not flagged (HTTPS, own domain)")
def _():
    r = analyze_url("https://github.com/login")
    assert r["verdict"] == "clean", r
    assert "Missing HTTPS on a login/account-like path" not in rules_of(r), r


@case("genuine brand domain is not flagged for impersonation")
def _():
    r = analyze_url("https://www.paypal.com/signin")
    assert "Brand-name impersonation" not in rules_of(r), r
    assert r["verdict"] == "clean", r


# --- One test per major rule -------------------------------------------------

@case("IP-literal hostname rule fires")
def _():
    r = analyze_url("https://185.220.101.4/index.html")
    assert "IP-literal hostname" in rules_of(r), r


@case("punycode / lookalike domain rule fires")
def _():
    r = analyze_url("https://xn--pple-43d.com/login")
    assert "Punycode / lookalike domain" in rules_of(r), r


@case("excessive subdomains rule fires")
def _():
    r = analyze_url("https://a.b.c.login.example.com/")
    assert "Excessive subdomains" in rules_of(r), r


@case("normal subdomains do not trigger the excessive-subdomain rule")
def _():
    r = analyze_url("https://mail.example.com/inbox")
    assert "Excessive subdomains" not in rules_of(r), r


@case("known URL shortener rule fires")
def _():
    r = analyze_url("https://bit.ly/3xYzAb")
    assert "Known URL shortener" in rules_of(r), r


@case("'@' authority trick rule fires and names the real host")
def _():
    r = analyze_url("https://www.paypal.com@evil.com/login")
    assert "'@' in the URL authority" in rules_of(r), r
    finding = next(f for f in r["findings"]
                   if f["rule"] == "'@' in the URL authority")
    assert "evil.com" in finding["detail"], finding


@case("missing HTTPS on a login path rule fires over HTTP only")
def _():
    r = analyze_url("http://example-shop.com/account/login")
    assert "Missing HTTPS on a login/account-like path" in rules_of(r), r
    assert r["verdict"] == "suspicious", r


@case("brand impersonation in a subdomain rule fires")
def _():
    r = analyze_url("https://paypal.secure-login.example.com/")
    assert "Brand-name impersonation" in rules_of(r), r


@case("suspicious TLD rule fires")
def _():
    r = analyze_url("https://free-prize.xyz/claim")
    assert "Suspicious TLD" in rules_of(r), r


@case("percent-encoding tricks rule fires")
def _():
    r = analyze_url("https://example.com/%2e%2e/%2e%2e/login")
    assert "Percent-encoding tricks" in rules_of(r), r


@case("unusually long URL rule fires")
def _():
    r = analyze_url("https://example.com/" + "a" * 120)
    assert "Unusually long URL" in rules_of(r), r


# --- Verdict thresholds -------------------------------------------------------

@case("verdict thresholds: 0-19 clean, 20-49 suspicious, 50+ malicious")
def _():
    assert verdict_for_score(0) == "clean"
    assert verdict_for_score(19) == "clean"
    assert verdict_for_score(20) == "suspicious"
    assert verdict_for_score(49) == "suspicious"
    assert verdict_for_score(50) == "malicious"
    assert verdict_for_score(100) == "malicious"


@case("stacked signals reach malicious (IP + HTTP login path)")
def _():
    r = analyze_url("http://185.220.101.4/paypal/secure-login")
    assert r["score"] >= 50, r
    assert r["verdict"] == "malicious", r


@case("stacked signals reach malicious (brand impersonation + bad TLD)")
def _():
    r = analyze_url("https://paypal.verify-account.xyz/signin")
    assert r["verdict"] == "malicious", r
    assert "Brand-name impersonation" in rules_of(r), r
    assert "Suspicious TLD" in rules_of(r), r


def main():
    passed = 0
    for name, fn in TESTS:
        try:
            fn()
        except AssertionError as exc:
            print(f"FAIL: {name}\n      {exc}")
        except Exception as exc:  # noqa: BLE001 - report any test error
            print(f"ERROR: {name}\n       {type(exc).__name__}: {exc}")
        else:
            passed += 1
            print(f"PASS: {name}")
    total = len(TESTS)
    print(f"\n{passed}/{total} tests passed.")
    return 0 if passed == total else 1


def test_analyzer_cases():
    for name, fn in TESTS:
        fn()


if __name__ == "__main__":
    raise SystemExit(main())
