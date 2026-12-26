# CYBERSCOPE — Intelligent Website & Network Security Analyzer

> **Master's Degree Cybersecurity Project**  
> Modular, authorized-only, non-destructive reconnaissance and security posture assessment platform built with Python 3.12, PySide6, SQLite, ReportLab, Matplotlib, Plotly, and optional FastAPI.

---

## Key Features

- **Module A — Website Analyzer:** Availability & latency checks, HTTP/HTTPS & redirect enforcement, HTTP security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), cookie security flags (`Secure`, `HttpOnly`, `SameSite`), non-invasive server/technology fingerprinting, `robots.txt` / `sitemap.xml` / `security.txt` discovery, form & mixed-content checks, and passive exposure indicators.
- **SSL/TLS Analyzer:** Verified handshake inspection, negotiated protocol/cipher strength, X.509 certificate metadata via `cryptography` (subject, issuer, SANs, expiration countdown, signature algorithm, key size), and deprecated TLS 1.0/1.1 acceptance probes.
- **DNS Analyzer:** `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SOA`, `CAA`, reverse DNS (`PTR`), SPF/DMARC hygiene evaluation, and DNSSEC `DS` presence check.
- **Module B — IP & Network Analyzer:** IPv4/IPv6 RFC classification, reverse DNS, ICMP echo reachability/latency, WHOIS lookup, optional geolocation via public `ip-api.com`, safe rate-limited TCP connect port checks (capped at 128 ports), and optional Nmap integration (`-sT -sV --version-light -T3` — no stealth or exploit flags).
- **Module C — Non-Destructive Vulnerability Assessment:** Curated OWASP Top 10 posture checks (directory index exposure, `OPTIONS` risky methods, harmless CORS origin reflection test, 6 curated sensitive metadata paths such as `/.env` and `/.git/HEAD`, and banner-based EOL software indicators). No exploits, payloads, brute force, credential attacks, WAF bypass, or DoS.
- **Module D — Passive Reconnaissance:** Certificate Transparency subdomain discovery (`crt.sh`), domain-to-IP relationship mapping, technology aggregation, and unified asset inventory.
- **Module E — Transparent Risk Scoring Engine:** Automated 0–100 security score with letter grade (`A`–`F`), weighted severity deductions, tier caps, deduplication, and explicit distinction between **Confirmed** findings (100% weight) and **Potential Indicators** (50% weight).
- **Desktop GUI (PySide6):** Dark charcoal/obsidian interface with subtle electric-blue/cyan accents, 9 views, animated radial score gauge, embedded Matplotlib charts, filterable findings table + evidence inspector, live activity console, keyboard shortcuts (`Ctrl+1`–`Ctrl+9`), and reduced-motion accessibility option.
- **Reporting & Persistence:** SQLite WAL-mode scan history and immutable audit trail, plus consultancy-grade **ReportLab PDF**, interactive **Plotly HTML**, **JSON**, and **CSV** exports.
- **Optional Local API:** FastAPI service bound strictly to `127.0.0.1`.

### UI Design References (`21ar/open-ui`)
Interface interaction ergonomics and dark surface hierarchies were adapted from the open-source `21ar/open-ui` design guide (`AI.md`):
- **Ref `1170541626` (Runmo Readiness Meter):** Informed `SecurityScoreGauge` — dark radial arc gauge with smooth easing deceleration, synchronized numeric/grade readout, and instant snap when Reduced Motion is enabled.
- **Ref `1601041007` (X NFL Games Tab Switch):** Informed the dark charcoal surface hierarchy, persistent left/top anchor chrome across view switches, explicit active state rail, keyboard navigation alternatives, and duplicate-scan submission prevention.

---

## Ethical & Safety Safeguards

- Explicit **Authorization Confirmation Dialog** required prior to every scan (logged to both SQLite `audit_logs` and `logs/audit.log`).
- **Private/RFC1918/loopback blocking** by default (must enable **Authorized Lab Mode** in Settings for `localhost` or internal lab ranges).
- Optional **Strict Scope Allowlist** supporting exact hosts, `*.wildcard.example.com`, IP addresses, and CIDR blocks.
- Conservative defaults: rate-limiting delay (`0.25s`), request timeouts (`6s`), capped TCP port scans (`128` ports max, `4` workers max).
- Strictly non-destructive checks only.

---

## Installation (Windows)

```powershell
# 1. Navigate to the project folder
cd C:\Users\IT\.gemini\antigravity\scratch\cyberscope

# 2. Create and activate virtual environment (Python 3.11+ required)
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt
```

**Optional external dependency — Nmap:**  
If [Nmap](https://nmap.org/download.html) is installed (`C:\Program Files (x86)\Nmap\nmap.exe` or on `PATH`), CYBERSCOPE automatically uses safe `-sT -sV --version-light -T3` version detection. Otherwise, it seamlessly falls back to the built-in Python TCP connect scanner.

---

## Running CYBERSCOPE

### Desktop GUI
```powershell
.\.venv\Scripts\python.exe main.py
```

### Headless Authorized CLI Scan
```powershell
.\.venv\Scripts\python.exe main.py --scan https://example.com --authorized --pdf
```
For an authorized local lab target:
```powershell
.\.venv\Scripts\python.exe main.py --scan http://127.0.0.1:8000 --authorized --allow-private --pdf
```

### Optional Local FastAPI Server (`127.0.0.1` only)
```powershell
.\.venv\Scripts\python.exe main.py --api
# Interactive API docs at http://127.0.0.1:8765/docs
```

### Running the Test Suite
```powershell
.\.venv\Scripts\pytest.exe -v
```

---

## Documentation

- [User Manual](docs/USER_MANUAL.md)
- [Technical Documentation](docs/TECHNICAL_DOCUMENTATION.md)
- [Cybersecurity Testing Methodology](docs/TESTING_METHODOLOGY.md)

## Known Limitations

- Passive CT subdomain discovery (`crt.sh`) and IP geolocation (`ip-api.com`) require outbound internet access and may occasionally rate-limit.
- Banner-based outdated software detection cannot verify vendor backported patches; such findings are labeled `Potential Indicator`.
- Some hosts drop ICMP ping packets; TCP connectivity checks provide supplemental status.
- `python-whois` queries depend on public registrar WHOIS servers (port 43), which may rate-limit or redact fields under GDPR.
