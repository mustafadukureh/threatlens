# ThreatLens: URL analyzer (v0.1)

Checks the text of a link for signs common in phishing URLs and explains each one.
It is static analysis only: it **never connects to or fetches the URL**.

A low score does not mean a link is safe. It means these checks found nothing.

## Run it

Requires Python 3.10+ and no third-party packages.

```
uv run python url_analyzer.py "http://bit.ly/abc123"
uv run python url_analyzer.py "http://bit.ly/abc123" --json
```

Run the tests:

```
uv run python -m unittest -v
```

## How it works

Each check that fires adds a **Signal**: a name, a point value, and a plain-English reason.
The score is the sum of the points, capped at 100.

| Score  | Level  |
|--------|--------|
| 0–19   | low    |
| 20–49  | medium |
| 50–100 | high   |

Checks include: unusual schemes (`data:`, `javascript:`), plain http, `@` tricks,
IP-address hosts, punycode, brand names in subdomains, lookalike domains
(character swaps like `paypa1` and one-letter typos like `gooogle`), URL shorteners,
risky TLDs, odd ports, phishing keywords, and long or heavily encoded URLs.

## Known limits

- No domain age or reputation checks: those need network lookups.
- The brand, shortener and TLD lists are small examples.
- Registered-domain detection is simplified and only knows a few two-part suffixes (like `co.uk`).
- Real domains one letter away from a brand are flagged as typos, for example `apply.com` against `apple`.

## Safety when testing

Test with made-up URLs (`example.com`, `192.0.2.x`). Don't open suspicious links.
