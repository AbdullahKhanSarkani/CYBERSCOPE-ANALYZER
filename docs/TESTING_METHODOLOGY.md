# CYBERSCOPE Cybersecurity Testing Methodology

## 1. Guiding Principles & Legal Compliance

CYBERSCOPE is designed strictly for **authorized security assessments**, defensive configuration reviews, and academic laboratory testing. Every engagement adheres to three rules:
1. **Explicit Authorization:** No scan executes without recorded analyst confirmation and scope metadata.
2. **Minimum Impact:** Rate limiting, bounded timeouts, and read-only probes prevent service disruption.
3. **Evidence Over Assumption:** Findings are only emitted when concrete technical evidence (header value, HTTP status, certificate field, TCP response, or matched HTML signature) is observed.

## 2. Assessment Lifecycle

1. **Scope & Target Validation:** Normalize URL/domain/IP, resolve DNS, enforce RFC1918/loopback block unless Authorized Lab Mode is active, check allowlist rules, and record an audit log entry.
2. **Passive Intelligence & DNS Hygiene:** Collect DNS records, inspect email authentication (`SPF`, `DMARC`), CAA, DNSSEC indicators, WHOIS, geolocation, and Certificate Transparency subdomains (`crt.sh`).
3. **Web & Transport Configuration Audit:** Analyze HTTP/HTTPS availability, redirect posture, security headers, cookies, forms, mixed content, server banners, and TLS protocol/cipher/certificate health.
4. **Authorized Network Exposure Review:** Execute polite TCP connect checks (or safe Nmap `-sT -sV --version-light -T3`) across the approved port subset.
5. **Non-Destructive OWASP Top 10 Posture Checks:** Evaluate A01 (Broken Access Control — directory index, CORS, exposed metadata), A02 (Cryptographic Failures — HTTP plaintext, weak TLS, expired/self-signed certs), A05 (Security Misconfiguration — missing headers, cookies, risky `OPTIONS`, version leaks), and A06 (Vulnerable/Outdated Components — banner version indicators).
6. **Risk Scoring & Triage:** Deduplicate findings, separate **Confirmed** observations from **Potential Indicators**, compute the 0–100 score, and produce prioritized remediation guidance.
7. **Reporting & Archival:** Persist scan results and audit trail in SQLite and export stakeholder-ready PDF/HTML/JSON/CSV deliverables.

## 3. Out-of-Scope Activities (Explicitly Excluded)

CYBERSCOPE intentionally excludes:
- Exploitation payloads (SQLi, XSS, SSRF, RCE, deserialization)
- Brute-force wordlists, fuzzing, or credential stuffing
- Stealth, fragmented, spoofed, or WAF-evasion scanning
- Denial-of-service / stress testing
- Authentication or access-control bypass attempts
- Unauthorized third-party network scanning

## 4. Verification Strategy

Automated verification uses:
- Unit tests for target validation, RFC1918 blocking, scope allowlists, port caps, and scoring math (`tests/test_target_validation.py`, `tests/test_risk_engine.py`).
- End-to-end integration tests against a controlled local fixture server simulating realistic misconfigurations (`tests/test_modules_localhost.py`).
- API authorization gate tests (`tests/test_local_api.py`).
- Visual desktop GUI verification via PySide6 offscreen rendering & screenshot capture.
