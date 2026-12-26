# CYBERSCOPE User Manual

## 1. Quick Start

1. Launch CYBERSCOPE: `.\.venv\Scripts\python.exe main.py`.
2. Enter an explicitly authorized target URL, domain, or IP in the top command bar (shortcut: `Ctrl+L`).
3. Choose a scan profile (`Full Security Assessment`, `Website Analyzer`, `IP Analyzer`, `Network & Port Analysis`, `Vulnerability Assessment`, or `Passive Reconnaissance`).
4. Click **Run Authorized Scan** (or press `Enter`).
5. Review the target normalization, resolved IPs, and scope note in the **Authorization & Scope Verification** dialog, check the confirmation box, and click **Authorize & Start Scan**.
6. Watch real-time module logs in the **Live Activity Console** and progress bar. You can click **Cancel** at any time for a graceful stop.

## 2. Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+1` – `Ctrl+9` | Jump directly between the 9 dashboard views |
| `Ctrl+L` | Focus the global target input field |
| `Enter` (in target box) | Start authorization & scan workflow |

## 3. Dashboard Views

1. **Overview (`Ctrl+1`):** Animated Security Score Gauge (`0–100`), KPI cards, Severity Distribution bar chart, Recent Scan Score Trend line chart, and highest-priority findings table.
2. **Website Scanner (`Ctrl+2`):** HTTP/HTTPS status, response latency, TLS protocol card, security header matrix (missing headers highlighted), X.509 certificate details, cookie attribute audit, `robots.txt`/`sitemap.xml`/`security.txt`, and raw response headers.
3. **IP Scanner (`Ctrl+3`):** IPv4/IPv6 properties, reverse DNS, ICMP ping latency, public geolocation/ASN, WHOIS summary, and full DNS record table (`A`, `AAAA`, `MX`, `NS`, `TXT`, `SOA`, `CAA`, SPF/DMARC/DNSSEC).
4. **Network Analysis (`Ctrl+4`):** Custom authorized TCP port list (capped safely at 128 ports), Nmap status badge, open ports table with banners/versions, and exposure classification.
5. **Vulnerability Assessment (`Ctrl+5`):** Filterable, searchable findings table (`All Severities`, `Confirmed` vs `Potential Indicator`) with a live bottom inspector showing OWASP/CWE mapping, exact collected evidence, and remediation advice.
6. **Reconnaissance (`Ctrl+6`):** Base domain, passive `crt.sh` subdomain list, and unified asset inventory with domain-to-IP mapping.
7. **Scan History (`Ctrl+7`):** Searchable SQLite history table (double-click to reload any past scan across every view), delete option, and immutable **Authorization Audit Log** tab.
8. **Reports (`Ctrl+8`):** Export active scan as consultancy-style **PDF**, interactive **Plotly HTML**, **JSON**, or **CSV**. Double-click any listed deliverable to open it.
9. **Settings (`Ctrl+9`):**
   - **Authorized Lab Mode:** Toggle to permit scanning `localhost` / RFC1918 lab ranges.
   - **Strict Scope Enforcement:** Restrict all scans to your explicit domain/wildcard/IP/CIDR allowlist.
   - **Conservative Scan Defaults:** Timeout, rate-limit delay, max TCP workers, Nmap toggle, OSINT/geolocation toggles.
   - **Accessibility:** **Reduced Motion** toggle snaps the score gauge cleanly without animation travel.
   - **Report Branding & Local API:** Customize Analyst/Organization cover details and start/stop the loopback-only FastAPI server.

## 4. Exporting Reports

- Click **Export PDF** in the top bar from any view to generate a styled multi-page PDF in `reports/`.
- Use the **Reports** page for interactive Plotly HTML charts, raw JSON (for SIEM/archival), or CSV findings spreadsheets.
