"""ThreatLens URL analyzer.

Static analysis only: this module NEVER connects to or fetches the URL.
It looks at the text of the link and reports signals that are common in
phishing links, with a score and a plain-English reason for each signal.

A low score does not mean a link is safe. It means these checks found nothing.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
from dataclasses import dataclass, asdict
from urllib.parse import urlparse

MAX_URL_LENGTH = 2048

# Small example lists. Real tools use much larger, maintained lists.
BRANDS = [
    "paypal", "google", "microsoft", "apple", "amazon", "netflix", "facebook",
    "instagram", "chase", "wellsfargo", "bankofamerica", "dropbox",
    "docusign", "linkedin",
]
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy",
}
RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga"}
KEYWORDS = [
    "login", "signin", "verify", "secure", "update", "account", "password",
    "invoice", "billing", "suspend", "confirm",
]
TWO_PART_SUFFIXES = {"co.uk", "org.uk", "com.au", "co.in", "com.br", "co.jp"}
HOMOGLYPHS = {"0": "o", "1": "l", "3": "e", "5": "s", "vv": "w"}


@dataclass
class Signal:
    name: str
    points: int
    detail: str


@dataclass
class UrlReport:
    url: str
    score: int
    level: str
    signals: list
    recommendation: str


def levenshtein(a: str, b: str) -> int:
    """Number of single-character edits needed to turn a into b."""
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def split_host(host: str):
    """Return (subdomain_labels, registered_label, suffix). Simplified on purpose."""
    labels = host.lower().strip(".").split(".")
    if len(labels) < 2:
        return [], labels[0] if labels else "", ""
    two = ".".join(labels[-2:])
    if two in TWO_PART_SUFFIXES and len(labels) >= 3:
        return labels[:-3], labels[-3], two
    return labels[:-2], labels[-2], labels[-1]


def undo_homoglyphs(label: str) -> str:
    out = label
    for fake, real in HOMOGLYPHS.items():
        out = out.replace(fake, real)
    return out


def analyze_url(raw: str) -> UrlReport:
    url = (raw or "").strip()
    if not url:
        raise ValueError("empty URL")
    if len(url) > MAX_URL_LENGTH:
        raise ValueError("URL too long")

    signals: list[Signal] = []
    low = url.lower()

    # Add a scheme if missing so urlparse finds the host. Not penalized.
    if "://" not in url and not low.startswith(("data:", "javascript:", "mailto:")):
        url_for_parse = "https://" + url
    else:
        url_for_parse = url
    try:
        parsed = urlparse(url_for_parse)
    except ValueError as e:  # e.g. "http://[abc/" -> Invalid IPv6 URL
        raise ValueError(f"malformed URL: {e}") from e

    if parsed.scheme.lower() not in ("http", "https"):
        signals.append(Signal(
            "unusual_scheme", 40,
            f"Scheme '{parsed.scheme}' is not http or https; links like this can run code or hide content."))
        return _finish(url, signals)

    if parsed.scheme.lower() == "http":
        signals.append(Signal("no_https", 10, "Uses http, so traffic is not encrypted."))

    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("URL has no host")

    # Userinfo trick: https://trusted.com@evil.example/
    if parsed.username is not None or "@" in parsed.netloc:
        signals.append(Signal(
            "userinfo_in_url", 35,
            "Contains '@' before the host; the real destination is the part after it."))

    # IP address instead of a name
    try:
        ipaddress.ip_address(host)
        signals.append(Signal("ip_host", 30, "Uses an IP address instead of a domain name."))
    except ValueError:
        pass

    # Punycode / non-ASCII hosts (lookalike characters)
    if any(l.startswith("xn--") for l in host.split(".")) or not host.isascii():
        signals.append(Signal(
            "punycode_or_non_ascii", 25,
            "Host uses internationalized characters, which can imitate familiar names."))

    subs, label, suffix = split_host(host)

    # Brand in the subdomain only: paypal.com.evil.example
    for brand in BRANDS:
        if label != brand and any(brand in s for s in subs):
            signals.append(Signal(
                "brand_in_subdomain", 35,
                f"'{brand}' appears in a subdomain, but the registered domain is '{label}.{suffix}'."))
            break

    # Lookalike registered domain
    if label and label not in BRANDS:
        norm = undo_homoglyphs(label)
        for brand in BRANDS:
            if norm == brand:
                signals.append(Signal(
                    "homoglyph_lookalike", 40,
                    f"'{label}' swaps characters to imitate '{brand}'."))
                break
            if len(brand) >= 5 and levenshtein(label, brand) == 1:
                signals.append(Signal(
                    "typo_lookalike", 30,
                    f"'{label}' is one character away from '{brand}'."))
                break
            if brand in label.split("-"):
                signals.append(Signal(
                    "brand_with_extra_words", 25,
                    f"'{label}' combines '{brand}' with other words."))
                break

    # Subdomain depth
    if len(subs) >= 3:
        signals.append(Signal("many_subdomains", 10, f"{len(subs)} subdomain levels can hide the real domain."))

    # URL shorteners
    if f"{label}.{suffix}" in SHORTENERS:
        signals.append(Signal("url_shortener", 20, "Shortened link; the destination is hidden."))

    # Risky TLD
    if suffix.split(".")[-1] in RISKY_TLDS:
        signals.append(Signal("risky_tld", 10, f"'.{suffix}' is often used in abuse (also used legitimately)."))

    # Non-standard port
    try:
        if parsed.port not in (None, 80, 443):
            signals.append(Signal("odd_port", 10, f"Uses port {parsed.port}."))
    except ValueError:
        signals.append(Signal("invalid_port", 10, "Port number is not valid."))

    # Keywords (weak signal on their own, many legitimate sites use them)
    found = sorted({k for k in KEYWORDS if k in low})
    if len(found) >= 2:
        signals.append(Signal("urgency_keywords", 8, f"Contains {', '.join(found)}."))
    elif len(found) == 1:
        signals.append(Signal("keyword", 3, f"Contains '{found[0]}'."))

    # Length, hyphens, encoding
    if len(url) > 100:
        signals.append(Signal("long_url", 5, "Very long URL."))
    if host.count("-") >= 3:
        signals.append(Signal("many_hyphens", 8, "Host has many hyphens."))
    if url.count("%") >= 5:
        signals.append(Signal("heavy_encoding", 5, "Heavy percent-encoding can hide the real path."))

    return _finish(url, signals)


def _finish(url: str, signals: list) -> UrlReport:
    score = min(100, sum(s.points for s in signals))
    if score < 20:
        level, rec = "low", "No strong indicators found. This does not prove the link is safe."
    elif score < 50:
        level, rec = "medium", "Some indicators found. Do not enter credentials; verify the sender another way."
    else:
        level, rec = "high", "Multiple indicators found. Do not open this link."
    return UrlReport(url=url, score=score, level=level, signals=signals, recommendation=rec)


def main() -> None:
    p = argparse.ArgumentParser(description="Static URL risk check (never fetches the URL).")
    p.add_argument("url")
    p.add_argument("--json", action="store_true", help="print JSON")
    args =  p.parse_args()
    try:
        report = analyze_url(args.url)
    except ValueError as e:
        p.exit(2, f"error: {e}\n")
    if args.json:
        print(json.dumps(asdict(report), indent=2))
        return
    print(f"URL:    {report.url}")
    print(f"Score:  {report.score}/100 ({report.level})")
    for s in report.signals:
        print(f"  +{s.points:<3} {s.name}: {s.detail}")
    print(f"Advice: {report.recommendation}")


if __name__ == "__main__":
    main()