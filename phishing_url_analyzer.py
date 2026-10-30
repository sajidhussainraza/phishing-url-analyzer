#!/usr/bin/env python3
"""Phishing URL Analyzer: score a URL for phishing indicators.

A small, dependency-free (standard library only) command-line tool that
checks a URL against a set of heuristic rules and returns a verdict of
clean, suspicious, or malicious, with the matched rule and a plain
explanation for each finding.

The tool NEVER fetches the URL or makes any network call. It only inspects
the URL string itself, so it is safe to run offline on any URL, including
ones you would never want to visit.

Usage:
    python3 phishing_url_analyzer.py <url>
    python3 phishing_url_analyzer.py -f urls.txt   # one URL per line

Scoring and verdicts (documented thresholds):
    Each matched rule adds points (see RULES below). The total score maps
    to a verdict:
        score >= 50   -> malicious
        score 20-49   -> suspicious
        score 0-19    -> clean

    A single weak signal (for example an unusual TLD on its own) is not
    enough to call a URL suspicious. Strong signals, or several signals
    stacking up, push the verdict higher. These are heuristics, not proof:
    see the limitations note in README.md.
"""

import argparse
import ipaddress
import re
import sys
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Rule data
# ---------------------------------------------------------------------------

# Domains of well-known URL shorteners. A shortened link hides the real
# destination, which is exactly what a phishing message wants.
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bit.do", "mcaf.ee", "shorturl.at", "tiny.cc",
    "rebrand.ly", "cutt.ly", "shrtco.de", "rb.gy",
}

# Top-level domains abused disproportionately often for phishing and scam
# sites. A TLD alone is only a weak signal (15 points), never a verdict.
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq",          # free TLDs, heavily abused
    "xyz", "top", "click", "link",         # cheap, bulk-registered
    "zip", "mov",                          # look like file names
    "buzz", "country", "cam", "rest", "bar",
}

# Brand names phishers impersonate. The rule fires only when the brand
# string appears in a SUBDOMAIN of an unrelated domain, e.g.
# paypal.secure-login.example.com. A genuine brand domain such as
# www.paypal.com is never flagged by this rule.
BRAND_NAMES = {
    "paypal", "google", "facebook", "microsoft", "apple", "amazon",
    "netflix", "instagram", "whatsapp", "linkedin", "twitter",
    "chase", "hsbc", "bankofamerica", "wellsfargo",
    "binance", "coinbase", "adobe", "dropbox",
}

# Path words that suggest the page handles credentials or money. Combined
# with plain HTTP (no encryption), that is a serious red flag.
SENSITIVE_PATH_WORDS = {
    "login", "signin", "sign-in", "account", "password", "verify",
    "secure", "banking", "checkout", "payment", "auth",
}

# Percent-encoded characters that are suspicious inside a URL: a null byte,
# an encoded dot or slash (path tricks), an encoded backslash, or an
# encoded "@" (authority confusion). Heavy percent-encoding in general
# (3 or more encoded sequences) is also flagged.
SUSPICIOUS_ENCODINGS = re.compile(r"%00|%2e|%2f|%5c|%40", re.IGNORECASE)
ANY_ENCODING = re.compile(r"%[0-9a-fA-F]{2}")

# A URL longer than this many characters is unusual for a legitimate link
# and often hides the real destination behind tracking parameters.
LONG_URL_THRESHOLD = 100


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _registered_domain(hostname):
    """Best-effort registered domain: the last two labels of the host.

    Good enough for heuristic checks (shorteners, TLDs, brand domains).
    """
    labels = hostname.split(".")
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return hostname


def _subdomain_labels(hostname):
    """Labels in front of the registered domain, e.g. ['mail'] for
    mail.example.com, or [] when there is no subdomain."""
    labels = hostname.split(".")
    if len(labels) > 2:
        return labels[:-2]
    return []


# ---------------------------------------------------------------------------
# Rules: each returns a finding dict, or None when the rule does not fire.
# A finding carries the rule name, what was found, a plain explanation,
# and the points the rule adds to the score.
# ---------------------------------------------------------------------------

def rule_ip_literal(parsed, raw_url):
    host = parsed.hostname or ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return {
        "rule": "IP-literal hostname",
        "detail": f"Host is a raw IP address: {host}",
        "explanation": "Legitimate sites use domain names. Phishing links "
                       "often use a bare IP address so there is no domain "
                       "reputation to check.",
        "points": 40,
    }


def rule_punycode(parsed, raw_url):
    host = parsed.hostname or ""
    if any(label.startswith("xn--") for label in host.split(".")):
        return {
            "rule": "Punycode / lookalike domain",
            "detail": f"Host contains a punycode label: {host}",
            "explanation": "Punycode lets attackers register domains that "
                           "look identical to a trusted brand in a browser "
                           "(for example, using Cyrillic letters).",
            "points": 25,
        }
    return None


def rule_excessive_subdomains(parsed, raw_url):
    host = parsed.hostname or ""
    labels = host.split(".")
    if len(labels) > 4:  # more than two subdomain levels
        return {
            "rule": "Excessive subdomains",
            "detail": f"Host has {len(labels) - 2} subdomain levels: {host}",
            "explanation": "Deep subdomain chains are used to bury the real "
                           "domain at the end while a trusted name sits at "
                           "the front of the address.",
            "points": 15,
        }
    return None


def rule_url_shortener(parsed, raw_url):
    host = parsed.hostname or ""
    if _registered_domain(host) in SHORTENER_DOMAINS:
        return {
            "rule": "Known URL shortener",
            "detail": f"Host is a URL shortener: {host}",
            "explanation": "Shorteners hide the real destination, so you "
                           "cannot tell where the link goes before clicking.",
            "points": 20,
        }
    return None


def rule_at_sign(parsed, raw_url):
    # In https://trusted.com@evil.com/, the browser goes to evil.com and
    # ignores everything before the "@".
    netloc = parsed.netloc or ""
    if "@" in netloc:
        shown, _, real = netloc.partition("@")
        return {
            "rule": "'@' in the URL authority",
            "detail": f"Address shows '{shown}' but the browser goes to "
                      f"'{parsed.hostname}'",
            "explanation": "Everything before '@' in an address is ignored "
                           "for routing. Attackers put a trusted name there "
                           "to disguise the real destination.",
            "points": 30,
        }
    return None


def rule_http_login_path(parsed, raw_url):
    if parsed.scheme != "http":
        return None
    path = parsed.path.lower()
    hit = next((w for w in SENSITIVE_PATH_WORDS if w in path), None)
    if hit is None:
        return None
    return {
        "rule": "Missing HTTPS on a login/account-like path",
        "detail": f"Plain HTTP page with a '{hit}' path: {parsed.path}",
        "explanation": "Login, account, and payment pages must use HTTPS. "
                       "Over plain HTTP, credentials and session data can "
                       "be read or changed in transit.",
        "points": 25,
    }


def rule_brand_impersonation(parsed, raw_url):
    host = (parsed.hostname or "").lower()
    registered = _registered_domain(host)
    for brand in sorted(BRAND_NAMES):
        # Skip when the registered domain itself is the brand's own domain.
        if brand in registered:
            continue
        if any(brand in label for label in _subdomain_labels(host)):
            return {
                "rule": "Brand-name impersonation",
                "detail": f"Brand '{brand}' appears in a subdomain of "
                          f"unrelated domain '{registered}'",
                "explanation": "The brand name sits in a subdomain the brand "
                               "does not own. The real site is the domain "
                               "at the end of the address, not the brand.",
                "points": 35,
            }
    return None


def rule_suspicious_tld(parsed, raw_url):
    host = parsed.hostname or ""
    tld = host.rsplit(".", 1)[-1].lower() if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        return {
            "rule": "Suspicious TLD",
            "detail": f"Domain ends with .{tld}",
            "explanation": "This top-level domain is abused far more often "
                           "than most for phishing and scam sites. On its "
                           "own it proves nothing, but it adds to the score.",
            "points": 15,
        }
    return None


def rule_percent_encoding(parsed, raw_url):
    if SUSPICIOUS_ENCODINGS.search(raw_url):
        found = sorted(set(m.group(0).lower()
                           for m in SUSPICIOUS_ENCODINGS.finditer(raw_url)))
        return {
            "rule": "Percent-encoding tricks",
            "detail": f"URL contains encoded characters: {', '.join(found)}",
            "explanation": "Encoding characters like dots, slashes, or '@' "
                           "is a way to disguise the real path or host from "
                           "both people and simple filters.",
            "points": 20,
        }
    if len(ANY_ENCODING.findall(raw_url)) >= 3:
        return {
            "rule": "Percent-encoding tricks",
            "detail": "URL contains heavy percent-encoding "
                      f"({len(ANY_ENCODING.findall(raw_url))} encoded sequences)",
            "explanation": "Large amounts of percent-encoding make a URL "
                           "hard to read and are often used to hide what "
                           "the link really points to.",
            "points": 20,
        }
    return None


def rule_long_url(parsed, raw_url):
    if len(raw_url) > LONG_URL_THRESHOLD:
        return {
            "rule": "Unusually long URL",
            "detail": f"URL is {len(raw_url)} characters long "
                      f"(threshold: {LONG_URL_THRESHOLD})",
            "explanation": "Very long URLs are often padded with tracking "
                           "parameters to push the real destination out of "
                           "view in a message preview.",
            "points": 10,
        }
    return None


# The full rule set, in the order findings are reported.
RULES = [
    rule_ip_literal,
    rule_punycode,
    rule_excessive_subdomains,
    rule_url_shortener,
    rule_at_sign,
    rule_http_login_path,
    rule_brand_impersonation,
    rule_suspicious_tld,
    rule_percent_encoding,
    rule_long_url,
]


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def verdict_for_score(score):
    """Map a total score to a verdict (thresholds documented in the
    module docstring)."""
    if score >= 50:
        return "malicious"
    if score >= 20:
        return "suspicious"
    return "clean"


def analyze_url(url):
    """Analyze one URL. Returns a dict with the URL, score, verdict, and
    a list of findings (each with rule, detail, explanation, points).

    Raises ValueError for URLs that cannot be parsed or have no host.
    No network call is made.
    """
    raw = url.strip()
    if not raw:
        raise ValueError("empty URL")
    if "://" not in raw:
        # Assume HTTPS for a bare domain/path so parsing still works.
        raw = "https://" + raw
    parsed = urlparse(raw)
    if not parsed.hostname:
        raise ValueError(f"could not parse a hostname from: {url!r}")

    findings = []
    for rule in RULES:
        finding = rule(parsed, raw)
        if finding is not None:
            findings.append(finding)

    score = sum(f["points"] for f in findings)
    return {
        "url": raw,
        "score": score,
        "verdict": verdict_for_score(score),
        "findings": findings,
    }


def format_result(result):
    """Render one analysis result as human-readable text."""
    lines = [
        f"URL:     {result['url']}",
        f"Verdict: {result['verdict'].upper()} (score {result['score']})",
    ]
    if not result["findings"]:
        lines.append("Findings: none. No phishing indicators found.")
    else:
        lines.append("Findings:")
        for f in result["findings"]:
            lines.append(f"  - [{f['rule']}] (+{f['points']}) {f['detail']}")
            lines.append(f"      {f['explanation']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def iter_urls_from_file(path):
    """Yield URLs from a file, one per line. Blank lines and lines
    starting with '#' are ignored."""
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line and not line.startswith("#"):
                yield line


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Score a URL for phishing indicators "
                    "(offline, heuristic only)."
    )
    parser.add_argument("url", nargs="?",
                        help="a single URL to analyze")
    parser.add_argument("-f", "--file", metavar="PATH",
                        help="read URLs from a file, one per line")
    args = parser.parse_args(argv)

    urls = []
    if args.file:
        urls.extend(iter_urls_from_file(args.file))
    if args.url:
        urls.append(args.url)
    if not urls:
        parser.error("provide a URL or -f/--file")

    failed = False
    for url in urls:
        try:
            result = analyze_url(url)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            failed = True
            continue
        print(format_result(result))
        print()
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
