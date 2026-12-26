# CYBERSCOPE Technical Documentation

## Architecture Overview

```
GUI (PySide6) / CLI / Local FastAPI (127.0.0.1)
                  │
                  ▼
     ScannerEngine (core/scanner_engine.py)
       ├── target_validation.py  (Scope, RFC1918 guard, audit log)
       ├── Modules (A–D)
       │     ├── dns_analyzer.py
       │     ├── website_analyzer.py
       │     ├── ssl_analyzer.py
       │     ├── ip_analyzer.py
       │     ├── port_scanner.py
       │     ├── vulnerability_checker.py
       │     └── reconnaissance.py
       ├── risk_engine.py        (Deduplication, 0–100 score, grade)
       ├── database.py           (SQLite WAL persistence)
       └── report_engine.py      (ReportLab PDF, Plotly HTML, JSON, CSV)
```

## Module Breakdown

### `config/settings.py`
Dataclass-backed JSON configuration (`config/cyberscope_config.json`) enforcing safe bounds on timeouts (`1–30s`), delays (`0.05–10s`), TCP workers (`1–16`), and loopback-only API binding.

### `core/models.py`
Defines `Severity` (`Critical`, `High`, `Medium`, `Low`, `Informational`), `Confidence` (`Confirmed`, `Potential Indicator`), `ScanProfile`, `Finding` (deterministic SHA-1 ID prefix `CS-...`), `ScoreBreakdown`, and `ScanResult`.

### `core/target_validation.py`
- Rejects illegal characters, whitespace, unsupported URI schemes (only `http`/`https`), and out-of-range ports.
- Strips embedded URL credentials for safety.
- Blocks private, loopback, link-local, multicast, and reserved IPs by default (`allow_private_networks=False`).
- Evaluates strict scope allowlists supporting exact domains, `*.wildcard`, IP literals, and CIDR subnets.
- Caps custom TCP port lists (`parse_port_spec`) at `128` ports.
- Writes timestamped `AUTH_APPROVED` / `AUTH_DENIED` events to `logs/audit.log`.

### `core/risk_engine.py`
- Deduplicates findings by normalized `(title, affected_asset)`.
- Score starts at `100` with weighted deductions and per-tier caps:
  - Critical: `25` (cap `60`)
  - High: `14` (cap `42`)
  - Medium: `7` (cap `28`)
  - Low: `3` (cap `12`)
  - Informational: `0`
- Confidence multiplier: `Confirmed = 1.0`, `Potential Indicator = 0.5`.
- Grade mapping: `A ≥ 90`, `B ≥ 80`, `C ≥ 65`, `D ≥ 50`, `F < 50`.

### `modules/website_analyzer.py`
Uses `requests` and `BeautifulSoup` (`html.parser`) for non-invasive inspection of HTTP/HTTPS status, redirects, security headers, raw `Set-Cookie` attributes, server/framework fingerprints, forms (flags plaintext password forms as `Critical`), mixed-content script URLs, passive HTML exposure patterns, `robots.txt`, `sitemap.xml`, and `/.well-known/security.txt`.

### `modules/ssl_analyzer.py`
Performs a verified TLS handshake followed (only on verification error) by an unverified metadata inspection solely to report exact evidence (expired, self-signed, hostname mismatch). Parses X.509 DER bytes via `cryptography` for subject, issuer, SANs, key type/size, and signature algorithm. Probes TLS 1.0 and TLS 1.1 acceptance politely.

### `modules/dns_analyzer.py`
Queries `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SOA`, `CAA`, reverse `PTR`, `_dmarc.<domain>`, SPF `v=spf1` hygiene, and DNSSEC `DS` records using `dnspython` (with standard `socket` fallback).

### `modules/ip_analyzer.py`
Classifies IPv4/IPv6 properties via Python's `ipaddress`, resolves rDNS, runs single-packet OS `ping` (no `shell=True`), performs optional geolocation via `ip-api.com`, and queries WHOIS via `python-whois`.

### `modules/port_scanner.py`
Runs standard OS TCP `connect_ex()` checks with bounded `ThreadPoolExecutor` workers and polite delays, collecting non-intrusive service banners. Automatically detects Nmap on Windows/Linux/macOS and restricts invocation strictly to `-sT -sV --version-light -Pn -T3 --open`.

### `modules/vulnerability_checker.py`
Performs 5 safe, read-only check groups:
1. Autoindex / directory listing detection.
2. HTTP `OPTIONS` method disclosure check.
3. Harmless CORS `Origin` reflection test (`https://cyberscope-cors-check.invalid`).
4. 6 curated configuration metadata paths (`/.env`, `/.git/HEAD`, `/phpinfo.php`, `/server-status`, `/.htaccess`, `/crossdomain.xml`) verified by content regex to avoid SPA false positives.
5. Banner-based EOL/older software version indicators (`Potential Indicator` confidence).

### `modules/reconnaissance.py`
Passive Certificate Transparency subdomain discovery via `crt.sh`, polite DNS resolution (capped at 12 subdomains), technology stack aggregation, and unified asset inventory.

### `database/database.py`
Thread-safe SQLite storage using WAL journal mode and foreign keys (`scans`, `findings`, `assets`, `audit_logs`).

### `core/report_engine.py`
Produces consultancy-grade multi-page PDF deliverables via ReportLab (cover page, score banner, embedded Matplotlib severity chart, methodology/limitations, technical profile, open ports, keep-together finding cards with monospace evidence), plus Plotly interactive HTML, JSON, and CSV exports.
