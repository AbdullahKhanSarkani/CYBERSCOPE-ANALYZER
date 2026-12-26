"""Module A: Website Analyzer (non-invasive HTTP/HTTPS posture & fingerprinting)."""

from __future__ import annotations

import re
import time
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from core.models import Confidence, Finding, Severity

# Security headers expected on hardened web applications
SECURITY_HEADERS = {
    "strict-transport-security": {
        "display": "Strict-Transport-Security (HSTS)",
        "severity": Severity.MEDIUM,
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-319",
        "description": "HSTS enforces HTTPS connections and protects against SSL-stripping and downgrade attacks.",
        "remediation": "Set 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on HTTPS responses.",
        "https_only": True,
    },
    "content-security-policy": {
        "display": "Content-Security-Policy (CSP)",
        "severity": Severity.MEDIUM,
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-693",
        "description": "CSP restricts allowed script, style, and resource origins to reduce XSS and data-injection risk.",
        "remediation": "Deploy a strict Content-Security-Policy starting in Report-Only mode, avoiding 'unsafe-inline' and 'unsafe-eval'.",
        "https_only": False,
    },
    "x-frame-options": {
        "display": "X-Frame-Options",
        "severity": Severity.LOW,
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-1021",
        "description": "Missing clickjacking protection allows the site to be embedded in third-party iframes unless CSP frame-ancestors is set.",
        "remediation": "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN', or define CSP 'frame-ancestors'.",
        "https_only": False,
    },
    "x-content-type-options": {
        "display": "X-Content-Type-Options",
        "severity": Severity.LOW,
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-16",
        "description": "Without 'nosniff', browsers may MIME-sniff responses and misinterpret content types.",
        "remediation": "Set 'X-Content-Type-Options: nosniff' on all responses.",
        "https_only": False,
    },
    "referrer-policy": {
        "display": "Referrer-Policy",
        "severity": Severity.LOW,
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-200",
        "description": "Referrer-Policy limits sensitive URL path or query leakage to third-party origins.",
        "remediation": "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
        "https_only": False,
    },
    "permissions-policy": {
        "display": "Permissions-Policy",
        "severity": Severity.INFO,
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-693",
        "description": "Permissions-Policy controls browser features such as camera, microphone, and geolocation.",
        "remediation": "Define a restrictive Permissions-Policy disabling unneeded browser APIs.",
        "https_only": False,
    },
}

# Lightweight regex patterns for passive exposure checks inside HTML/text responses
_EXPOSURE_PATTERNS = [
    ("Private IPv4 Address in Response", re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"), Severity.LOW, Confidence.INDICATOR),
    ("Email Address Exposed", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,10}\b"), Severity.INFO, Confidence.CONFIRMED),
    ("HTML Comment Containing TODO/DEBUG/FIXME", re.compile(r"<!--[^>]{0,160}\b(?:TODO|FIXME|DEBUG|INTERNAL|STAGING)\b[^>]{0,160}-->", re.IGNORECASE), Severity.LOW, Confidence.INDICATOR),
    ("Possible Stack Trace / Debug Output", re.compile(r"(?:Traceback \(most recent call last\)|Fatal error:|SQLSTATE\[|at [a-zA-Z0-9_.]+\([a-zA-Z0-9_.]+:\d+\))"), Severity.MEDIUM, Confidence.INDICATOR),
]

# Simple technology signatures (non-invasive header/HTML markers)
_TECH_PATTERNS = {
    "WordPress": re.compile(r"wp-content/|wp-includes/|wordpress", re.I),
    "Drupal": re.compile(r"sites/default/files|drupal\.settings|drupal", re.I),
    "Joomla": re.compile(r"joomla!|/media/jui/", re.I),
    "React": re.compile(r"data-reactroot|__REACT_DEVTOOLS|react(?:-dom)?(?:\.min)?\.js", re.I),
    "Next.js": re.compile(r"__NEXT_DATA__|/_next/static/", re.I),
    "Vue.js": re.compile(r"data-v-[a-f0-9]{6,}|vue(?:\.runtime)?(?:\.min)?\.js", re.I),
    "Angular": re.compile(r"ng-version=|angular(?:\.min)?\.js", re.I),
    "jQuery": re.compile(r"jquery(?:-\d[\d.]*)?(?:\.min)?\.js", re.I),
    "Bootstrap": re.compile(r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js)", re.I),
    "Tailwind CSS": re.compile(r"tailwindcss|tailwind(?:\.min)?\.css", re.I),
    "Cloudflare": re.compile(r"cf-ray|cloudflare", re.I),
    "Django": re.compile(r"csrfmiddlewaretoken", re.I),
}


def _analyze_cookies(raw_set_cookies: List[str], is_https: bool, target_url: str) -> tuple[List[Dict[str, Any]], List[Finding]]:
    """Inspect Set-Cookie attributes for HttpOnly, Secure, and SameSite flags."""
    parsed_cookies: List[Dict[str, Any]] = []
    findings: List[Finding] = []
    for raw in raw_set_cookies:
        parts = [p.strip() for p in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        flags_lower = {p.lower() for p in parts[1:]}
        has_secure = "secure" in flags_lower
        has_httponly = "httponly" in flags_lower
        samesite = "None (unset)"
        for p in parts[1:]:
            if p.lower().startswith("samesite="):
                samesite = p.split("=", 1)[1].strip()
                break

        parsed_cookies.append(
            {
                "name": name,
                "secure": has_secure,
                "httponly": has_httponly,
                "samesite": samesite,
                "raw_preview": raw[:120],
            }
        )

        missing = []
        if is_https and not has_secure:
            missing.append("Secure")
        if not has_httponly:
            missing.append("HttpOnly")
        if samesite == "None (unset)":
            missing.append("SameSite")

        if missing:
            sev = Severity.MEDIUM if (is_https and not has_secure and not has_httponly) else Severity.LOW
            findings.append(
                Finding(
                    title=f"Cookie '{name}' Missing Security Attribute(s): {', '.join(missing)}",
                    severity=sev,
                    confidence=Confidence.CONFIRMED,
                    category="Session & Cookie Security",
                    module="website_analyzer",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    cwe="CWE-614" if "Secure" in missing else "CWE-1004",
                    affected_asset=target_url,
                    description=f"The cookie '{name}' is set without recommended attribute(s): {', '.join(missing)}.",
                    evidence=f"Set-Cookie: {name}=<redacted>; flags={'; '.join(parts[1:]) or 'none'}",
                    remediation="Add 'Secure', 'HttpOnly', and 'SameSite=Lax' (or 'Strict') to session and sensitive cookies.",
                    references=["https://owasp.org/www-community/controls/SecureCookieAttribute"],
                )
            )
    return parsed_cookies, findings


def analyze_website(
    target_url_or_host: str,
    target_type: str = "domain",
    timeout: float = 6.0,
    rate_limit_delay: float = 0.25,
    user_agent: str = "CYBERSCOPE-Authorized-Security-Audit/1.0 (Non-Destructive)",
    verify_ssl: bool = True,
    log_cb: Optional[Callable[[str], None]] = None,
) -> tuple[Dict[str, Any], List[Finding]]:
    """Perform safe, read-only web analysis on an authorized HTTP/HTTPS target."""
    def _log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    findings: List[Finding] = []
    data: Dict[str, Any] = {
        "reachable": False,
        "input": target_url_or_host,
        "final_url": "",
        "scheme": "",
        "http_available": False,
        "https_available": False,
        "http_redirects_to_https": None,
        "status_code": None,
        "reason": "",
        "response_time_ms": None,
        "content_length": 0,
        "content_type": "",
        "page_title": "",
        "meta_description": "",
        "redirect_chain": [],
        "headers": {},
        "security_headers": {},
        "cookies": [],
        "technologies": [],
        "forms_summary": [],
        "external_scripts_count": 0,
        "robots_txt": {"exists": False, "status": None, "snippet": "", "disallowed_paths": []},
        "sitemap_xml": {"exists": False, "status": None, "url_count": 0},
        "security_txt": {"exists": False, "status": None, "snippet": ""},
        "exposed_info_indicators": [],
        "server_header": "",
        "powered_by": "",
    }

    session = requests.Session()
    session.headers.update({"User-Agent": user_agent, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"})

    # Determine candidate URLs (prefer HTTPS first unless explicit http:// given)
    if target_type == "url" and "://" in target_url_or_host:
        candidates = [target_url_or_host]
        parsed = urlparse(target_url_or_host)
        alt_scheme = "http" if parsed.scheme == "https" else "https"
        if not parsed.port:
            alt_url = f"{alt_scheme}://{parsed.netloc}{parsed.path or ''}"
        else:
            alt_url = None
    else:
        host = target_url_or_host
        candidates = [f"https://{host}", f"http://{host}"]
        alt_url = None

    primary_resp: Optional[requests.Response] = None
    for url in candidates:
        _log(f"[WEB] Requesting {url}...")
        t0 = time.perf_counter()
        try:
            resp = session.get(url, timeout=timeout, allow_redirects=True, verify=verify_ssl)
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
            data["response_time_ms"] = elapsed_ms
            primary_resp = resp
            if url.startswith("https://"):
                data["https_available"] = True
            else:
                data["http_available"] = True
            break
        except requests.exceptions.SSLError as exc:
            _log(f"[WEB] SSL verification error on {url}: {exc}")
            # Retry once with verify=False solely to inspect headers/response (reported clearly!)
            try:
                resp = session.get(url, timeout=timeout, allow_redirects=True, verify=False)
                data["response_time_ms"] = round((time.perf_counter() - t0) * 1000, 1)
                data["ssl_verify_bypassed_for_inspection"] = True
                data["https_available"] = True
                primary_resp = resp
                break
            except requests.RequestException:
                continue
        except requests.RequestException as exc:
            _log(f"[WEB] Could not connect to {url}: {exc.__class__.__name__}")
            continue

    if primary_resp is None:
        data["error"] = "Target web service did not respond over HTTP or HTTPS."
        return data, findings

    # Check HTTP -> HTTPS redirect behavior when we hit HTTPS first
    if primary_resp.url.startswith("https://") and not (target_type == "url" and target_url_or_host.startswith("http://")):
        parsed_final = urlparse(primary_resp.url)
        if not parsed_final.port:
            time.sleep(rate_limit_delay)
            try:
                http_check = session.get(
                    f"http://{parsed_final.hostname}",
                    timeout=min(timeout, 4.0),
                    allow_redirects=False,
                    verify=False,
                )
                data["http_available"] = True
                loc = http_check.headers.get("Location", "")
                if http_check.status_code in (301, 302, 303, 307, 308) and loc.lower().startswith("https://"):
                    data["http_redirects_to_https"] = True
                elif http_check.status_code == 200:
                    data["http_redirects_to_https"] = False
                    findings.append(
                        Finding(
                            title="Plaintext HTTP Does Not Redirect to HTTPS",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.CONFIRMED,
                            category="Transport Security",
                            module="website_analyzer",
                            owasp_category="A02:2021 - Cryptographic Failures",
                            cwe="CWE-319",
                            affected_asset=f"http://{parsed_final.hostname}",
                            description="The server returned HTTP 200 over unencrypted HTTP instead of redirecting visitors to HTTPS.",
                            evidence=f"GET http://{parsed_final.hostname} returned HTTP {http_check.status_code} (no HTTPS redirect).",
                            remediation="Configure a permanent 301/308 redirect from HTTP (port 80) to HTTPS (port 443) and enable HSTS.",
                        )
                    )
            except requests.RequestException:
                pass

    # Populate core response details
    data["reachable"] = True
    data["final_url"] = primary_resp.url
    data["scheme"] = urlparse(primary_resp.url).scheme
    data["status_code"] = primary_resp.status_code
    data["reason"] = primary_resp.reason or ""
    data["content_type"] = primary_resp.headers.get("Content-Type", "")
    data["content_length"] = len(primary_resp.content or b"")
    data["redirect_chain"] = [
        {"status": r.status_code, "url": r.url} for r in primary_resp.history
    ]
    data["headers"] = {k: v for k, v in primary_resp.headers.items()}
    data["server_header"] = primary_resp.headers.get("Server", "")
    data["powered_by"] = primary_resp.headers.get("X-Powered-By", "")

    headers_lower = {k.lower(): v for k, v in primary_resp.headers.items()}
    is_https = data["scheme"] == "https"

    if not is_https:
        findings.append(
            Finding(
                title="Website Served Over Unencrypted HTTP",
                severity=Severity.HIGH if primary_resp.status_code < 400 else Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                category="Transport Security",
                module="website_analyzer",
                owasp_category="A02:2021 - Cryptographic Failures",
                cwe="CWE-319",
                affected_asset=primary_resp.url,
                description="Traffic to this endpoint is transmitted in plaintext without TLS encryption, exposing requests and cookies to interception.",
                evidence=f"Final URL: {primary_resp.url} (HTTP {primary_resp.status_code})",
                remediation="Enable HTTPS with a valid TLS 1.2/1.3 certificate and redirect all HTTP requests to HTTPS.",
            )
        )

    # Security headers evaluation
    csp_val = headers_lower.get("content-security-policy", "")
    for hdr_key, meta in SECURITY_HEADERS.items():
        val = headers_lower.get(hdr_key)
        present = bool(val)
        data["security_headers"][meta["display"]] = val if present else "MISSING"
        if not present:
            if meta["https_only"] and not is_https:
                continue
            if hdr_key == "x-frame-options" and "frame-ancestors" in csp_val.lower():
                data["security_headers"][meta["display"]] = "Covered by CSP frame-ancestors"
                continue
            findings.append(
                Finding(
                    title=f"Missing Security Header: {meta['display']}",
                    severity=meta["severity"],
                    confidence=Confidence.CONFIRMED,
                    category="HTTP Security Headers",
                    module="website_analyzer",
                    owasp_category=meta["owasp"],
                    cwe=meta["cwe"],
                    affected_asset=primary_resp.url,
                    description=meta["description"],
                    evidence=f"Response header '{hdr_key}' was not present on {primary_resp.url}.",
                    remediation=meta["remediation"],
                    references=["https://owasp.org/www-project-secure-headers/"],
                )
            )
        elif hdr_key == "content-security-policy":
            low_csp = val.lower()
            if "'unsafe-inline'" in low_csp or "'unsafe-eval'" in low_csp:
                findings.append(
                    Finding(
                        title="Weak Content-Security-Policy Directives",
                        severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        category="HTTP Security Headers",
                        module="website_analyzer",
                        owasp_category="A05:2021 - Security Misconfiguration",
                        cwe="CWE-693",
                        affected_asset=primary_resp.url,
                        description="The CSP header permits 'unsafe-inline' or 'unsafe-eval', reducing protection against script injection.",
                        evidence=f"Content-Security-Policy: {val[:180]}",
                        remediation="Replace 'unsafe-inline' with nonces/hashes and remove 'unsafe-eval' where possible.",
                    )
                )
        elif hdr_key == "x-content-type-options" and val.lower().strip() != "nosniff":
            findings.append(
                Finding(
                    title="Invalid X-Content-Type-Options Header Value",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    category="HTTP Security Headers",
                    module="website_analyzer",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    cwe="CWE-16",
                    affected_asset=primary_resp.url,
                    description="X-Content-Type-Options is present but not set to 'nosniff'.",
                    evidence=f"X-Content-Type-Options: {val}",
                    remediation="Set the header value strictly to 'nosniff'.",
                )
            )

    # Server & X-Powered-By version disclosure
    if data["server_header"]:
        data["technologies"].append(f"Server: {data['server_header']}")
        if re.search(r"/\d+\.\d+", data["server_header"]):
            findings.append(
                Finding(
                    title="Server Software Version Disclosure",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    category="Information Disclosure",
                    module="website_analyzer",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    cwe="CWE-200",
                    affected_asset=primary_resp.url,
                    description="The HTTP Server header exposes a specific software version, helping attackers correlate known CVEs.",
                    evidence=f"Server: {data['server_header']}",
                    remediation="Suppress or minimize version tokens in the Server header (e.g., nginx 'server_tokens off;', Apache 'ServerTokens Prod').",
                )
            )

    if data["powered_by"]:
        data["technologies"].append(f"Backend: {data['powered_by']}")
        findings.append(
            Finding(
                title="X-Powered-By Header Exposes Backend Technology",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                category="Information Disclosure",
                module="website_analyzer",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe="CWE-200",
                affected_asset=primary_resp.url,
                description="The X-Powered-By header discloses backend framework or runtime information.",
                evidence=f"X-Powered-By: {data['powered_by']}",
                remediation="Remove or disable the X-Powered-By header in application or web server settings.",
            )
        )

    # Cookie analysis (extract all raw Set-Cookie headers cleanly)
    raw_cookies: List[str] = []
    if hasattr(primary_resp.raw, "headers") and hasattr(primary_resp.raw.headers, "getlist"):
        raw_cookies = list(primary_resp.raw.headers.getlist("Set-Cookie"))
    elif "Set-Cookie" in primary_resp.headers:
        raw_cookies = [primary_resp.headers["Set-Cookie"]]
    parsed_cookies, cookie_findings = _analyze_cookies(raw_cookies, is_https, primary_resp.url)
    data["cookies"] = parsed_cookies
    findings.extend(cookie_findings)

    # HTML / content passive parsing
    html_text = primary_resp.text if "html" in data["content_type"].lower() or primary_resp.text.lstrip().startswith("<") else ""
    if html_text:
        soup = BeautifulSoup(html_text, "html.parser")
        if soup.title and soup.title.string:
            data["page_title"] = soup.title.string.strip()[:120]
        meta_desc = soup.find("meta", attrs={"name": re.compile("^description$", re.I)})
        if meta_desc and meta_desc.get("content"):
            data["meta_description"] = str(meta_desc["content"]).strip()[:200]
        gen_meta = soup.find("meta", attrs={"name": re.compile("^generator$", re.I)})
        if gen_meta and gen_meta.get("content"):
            gen_val = str(gen_meta["content"]).strip()[:100]
            data["technologies"].append(f"Generator: {gen_val}")

        # Passive technology stack matching
        combined_sig = "\n".join([f"{k}: {v}" for k, v in data["headers"].items()]) + "\n" + html_text[:60000]
        for tech_name, pattern in _TECH_PATTERNS.items():
            if pattern.search(combined_sig) and tech_name not in data["technologies"]:
                data["technologies"].append(tech_name)

        # Form & mixed-content inspection
        base_host = urlparse(primary_resp.url).hostname or ""
        ext_scripts = 0
        for sc in soup.find_all("script", src=True):
            src = str(sc["src"])
            if src.startswith("http"):
                sc_parsed = urlparse(src)
                if sc_parsed.hostname and sc_parsed.hostname != base_host:
                    ext_scripts += 1
                if is_https and sc_parsed.scheme == "http":
                    findings.append(
                        Finding(
                            title="Mixed Content: Insecure HTTP Script Reference",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.CONFIRMED,
                            category="Transport Security",
                            module="website_analyzer",
                            owasp_category="A02:2021 - Cryptographic Failures",
                            cwe="CWE-311",
                            affected_asset=primary_resp.url,
                            description="An HTTPS page references a script loaded over plaintext HTTP, risking script tampering.",
                            evidence=f"<script src='{src[:140]}'>",
                            remediation="Update external script URLs to HTTPS and enforce CSP 'upgrade-insecure-requests'.",
                        )
                    )
        data["external_scripts_count"] = ext_scripts

        for form in soup.find_all("form")[:10]:
            action = str(form.get("action") or "")
            method = str(form.get("method") or "GET").upper()
            has_pw = bool(form.find("input", attrs={"type": re.compile("^password$", re.I)}))
            data["forms_summary"].append({"action": action[:100], "method": method, "has_password": has_pw})
            if has_pw and not is_https:
                findings.append(
                    Finding(
                        title="Password Form Submitted Over Unencrypted HTTP",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CONFIRMED,
                        category="Transport Security",
                        module="website_analyzer",
                        owasp_category="A02:2021 - Cryptographic Failures",
                        cwe="CWE-319",
                        affected_asset=primary_resp.url,
                        description="A login or password input form is served over unencrypted HTTP, exposing credentials in transit.",
                        evidence=f"Form method={method}, action='{action or '(self)'}' on {primary_resp.url}",
                        remediation="Serve all authentication forms exclusively over HTTPS with HSTS enabled.",
                    )
                )

        # Exposed info indicator regexes (non-intrusive, single sample page)
        sample_text = html_text[:80000]
        for label, pattern, sev, conf in _EXPOSURE_PATTERNS:
            matches = list(dict.fromkeys(m.group(0) for m in pattern.finditer(sample_text)))[:5]
            if matches:
                data["exposed_info_indicators"].append({"type": label, "samples": [s[:80] for s in matches]})
                if sev.rank >= Severity.LOW.rank:
                    findings.append(
                        Finding(
                            title=label,
                            severity=sev,
                            confidence=conf,
                            category="Information Disclosure",
                            module="website_analyzer",
                            owasp_category="A01:2021 - Broken Access Control" if "Stack Trace" in label else "A05:2021 - Security Misconfiguration",
                            cwe="CWE-200",
                            affected_asset=primary_resp.url,
                            description=f"Passive inspection detected pattern matching '{label}' in the returned HTML body.",
                            evidence=", ".join(s[:70] for s in matches[:3]),
                            remediation="Review and remove internal addresses, debug comments, or verbose error traces from production responses.",
                        )
                    )

    # Check robots.txt, sitemap.xml, /.well-known/security.txt (rate-limited)
    parsed_root = urlparse(primary_resp.url)
    origin = f"{parsed_root.scheme}://{parsed_root.netloc}"

    for key, path in (
        ("robots_txt", "/robots.txt"),
        ("sitemap_xml", "/sitemap.xml"),
        ("security_txt", "/.well-known/security.txt"),
    ):
        time.sleep(rate_limit_delay)
        check_url = urljoin(origin, path)
        try:
            r = session.get(check_url, timeout=min(timeout, 4.0), verify=verify_ssl, allow_redirects=True)
            data[key]["status"] = r.status_code
            if r.status_code == 200 and r.text.strip():
                ct = r.headers.get("Content-Type", "").lower()
                # Avoid false-positive SPA HTML fallback pages
                if key == "robots_txt" and ("user-agent" in r.text.lower() or "disallow" in r.text.lower() or "plain" in ct):
                    data[key]["exists"] = True
                    data[key]["snippet"] = r.text[:1000]
                    disallowed = [
                        line.split(":", 1)[1].strip()
                        for line in r.text.splitlines()
                        if line.lower().startswith("disallow:") and line.split(":", 1)[1].strip()
                    ]
                    data[key]["disallowed_paths"] = disallowed[:40]
                    _log(f"[WEB] Found robots.txt ({len(disallowed)} Disallow entries)")
                elif key == "sitemap_xml" and ("<urlset" in r.text.lower() or "<sitemapindex" in r.text.lower() or "xml" in ct):
                    data[key]["exists"] = True
                    data[key]["url_count"] = len(re.findall(r"<loc>", r.text, re.I))
                    _log(f"[WEB] Found sitemap.xml ({data[key]['url_count']} URLs)")
                elif key == "security_txt" and ("contact:" in r.text.lower() or "policy:" in r.text.lower()):
                    data[key]["exists"] = True
                    data[key]["snippet"] = r.text[:800]
                    _log("[WEB] Found /.well-known/security.txt")
        except requests.RequestException:
            continue

    if not data["security_txt"]["exists"]:
        findings.append(
            Finding(
                title="No security.txt Policy Published",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                category="Security Hygiene",
                module="website_analyzer",
                affected_asset=origin,
                description="No /.well-known/security.txt file was found to guide responsible vulnerability disclosure.",
                evidence=f"GET {origin}/.well-known/security.txt returned status {data['security_txt']['status']}.",
                remediation="Publish a RFC 9116 security.txt file with Contact and Expires fields.",
                references=["https://securitytxt.org/"],
            )
        )

    data["technologies"] = list(dict.fromkeys(data["technologies"]))
    _log(
        f"[WEB] Done: HTTP {data['status_code']} | {data['response_time_ms']} ms | "
        f"{len(data['technologies'])} tech marker(s) | {len(findings)} finding(s)"
    )
    return data, findings
