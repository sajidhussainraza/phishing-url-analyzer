#!/usr/bin/env python3
"""Generate examples.txt: built-in example URLs with analyzer verdicts.

The examples are a fixed, offline-safe mix of clean, suspicious, and
malicious URLs that demonstrate every verdict level. Nothing here is
fetched from the network; the analyzer only inspects the URL strings.

Run:  python3 generate_examples.py
Writes: examples.txt (next to this script)
"""

from pathlib import Path

from phishing_url_analyzer import analyze_url, format_result

# (URL, short note on why it is included)
EXAMPLES = [
    # Clean: a well-known reference site, no indicators at all.
    ("https://www.wikipedia.org/wiki/Phishing",
     "Clean reference page."),
    # Clean: a login page, but served over HTTPS on its own real domain.
    ("https://github.com/login",
     "Legitimate login page over HTTPS."),
    # Suspicious: a login/account page served over plain HTTP.
    ("http://example-shop.com/account/login",
     "HTTP login page: credentials would travel unencrypted."),
    # Suspicious: a shortened link that hides its real destination.
    ("https://bit.ly/3xYzAb",
     "URL shortener hides where the link really goes."),
    # Malicious: a raw IP address hosting a login page over plain HTTP.
    ("http://185.220.101.4/paypal/secure-login",
     "IP-literal host plus an HTTP login page."),
    # Malicious: a trusted brand name in a subdomain of an unrelated
    # domain, on a heavily abused TLD.
    ("https://paypal.verify-account.xyz/signin",
     "Brand impersonation in a subdomain plus a suspicious TLD."),
]


def main():
    output_path = Path(__file__).resolve().parent / "examples.txt"
    blocks = []
    for url, note in EXAMPLES:
        result = analyze_url(url)
        blocks.append(f"# {note}\n{format_result(result)}")
    text = "\n\n".join(blocks) + "\n"
    output_path.write_text(text)
    print(f"Wrote {len(EXAMPLES)} examples to {output_path}")
    verdicts = {}
    for url, _ in EXAMPLES:
        verdicts[analyze_url(url)["verdict"]] = \
            verdicts.get(analyze_url(url)["verdict"], 0) + 1
    print("Verdict mix:", ", ".join(
        f"{count} {verdict}" for verdict, count in sorted(verdicts.items())))


if __name__ == "__main__":
    main()
