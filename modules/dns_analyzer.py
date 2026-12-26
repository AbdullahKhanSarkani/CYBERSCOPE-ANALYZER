"""DNS analysis module: records collection, email security (SPF/DMARC), and rDNS."""

from __future__ import annotations

import ipaddress
import socket
from typing import Any, Callable, Dict, List, Optional

try:
    import dns.exception
    import dns.resolver
    import dns.reversename

    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

from core.models import Confidence, Finding, Severity

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")


def analyze_dns(
    hostname: str,
    timeout: float = 5.0,
    log_cb: Optional[Callable[[str], None]] = None,
) -> tuple[Dict[str, Any], List[Finding]]:
    """Collect DNS records and evaluate domain email/TLS-issuance security hygiene."""
    def _log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    findings: List[Finding] = []
    data: Dict[str, Any] = {
        "hostname": hostname,
        "is_ip": False,
        "records": {},
        "reverse_dns": [],
        "spf": None,
        "dmarc": None,
        "caa_present": False,
        "dnssec_ds_present": None,
        "dnspython_available": HAS_DNSPYTHON,
    }

    # Handle literal IP targets with reverse DNS only
    try:
        ip_obj = ipaddress.ip_address(hostname)
        data["is_ip"] = True
        _log(f"[DNS] Target is IP literal ({ip_obj}); running reverse DNS lookup.")
        try:
            rdns_host, aliases, _ = socket.gethostbyaddr(str(ip_obj))
            data["reverse_dns"] = [rdns_host] + [a for a in aliases if a != rdns_host]
            data["records"]["PTR"] = data["reverse_dns"]
        except socket.herror:
            data["reverse_dns"] = []
        return data, findings
    except ValueError:
        pass

    if hostname == "localhost":
        data["records"]["A"] = ["127.0.0.1"]
        data["reverse_dns"] = ["localhost"]
        return data, findings

    if not HAS_DNSPYTHON:
        _log("[DNS] dnspython unavailable; using standard socket resolution fallback.")
        try:
            infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
            ipv4 = sorted({i[4][0] for i in infos if ":" not in i[4][0]})
            ipv6 = sorted({i[4][0] for i in infos if ":" in i[4][0]})
            if ipv4:
                data["records"]["A"] = ipv4
            if ipv6:
                data["records"]["AAAA"] = ipv6
        except socket.gaierror as exc:
            data["error"] = str(exc)
        return data, findings

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    for rtype in RECORD_TYPES:
        try:
            answers = resolver.resolve(hostname, rtype)
            values = [ans.to_text().strip('"') for ans in answers]
            if values:
                data["records"][rtype] = values
                _log(f"[DNS] {rtype}: {len(values)} record(s)")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            continue
        except dns.exception.Timeout:
            _log(f"[DNS] Timeout querying {rtype} for {hostname}")
        except Exception:
            continue

    # Reverse DNS for discovered A/AAAA records (capped at 4)
    ips = (data["records"].get("A", []) + data["records"].get("AAAA", []))[:4]
    for ip_str in ips:
        try:
            rev_name = dns.reversename.from_address(ip_str)
            ptrs = [r.to_text().rstrip(".") for r in resolver.resolve(rev_name, "PTR")]
            data["reverse_dns"].extend([f"{ip_str} -> {p}" for p in ptrs])
        except Exception:
            continue

    # Evaluate email-auth DNS hygiene (SPF / DMARC / CAA) only when domain resolves
    txt_records = data["records"].get("TXT", [])
    spf_records = [t for t in txt_records if t.lower().startswith("v=spf1")]
    if spf_records:
        data["spf"] = spf_records[0]
        if "+all" in spf_records[0].lower():
            findings.append(
                Finding(
                    title="Overly Permissive SPF Record (+all)",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    category="DNS & Email Security",
                    module="dns_analyzer",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    cwe="CWE-290",
                    affected_asset=hostname,
                    description="The domain's SPF record uses '+all', allowing any host on the internet to claim authorization to send email for this domain.",
                    evidence=spf_records[0],
                    remediation="Replace '+all' with '-all' (hard fail) or '~all' (soft fail) after enumerating legitimate sending servers.",
                    references=["https://datatracker.ietf.org/doc/html/rfc7208"],
                )
            )
    elif data["records"].get("MX"):
        findings.append(
            Finding(
                title="Missing SPF Record on Mail-Enabled Domain",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                category="DNS & Email Security",
                module="dns_analyzer",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe="CWE-290",
                affected_asset=hostname,
                description="MX records exist for this domain, but no SPF (v=spf1) TXT record was published.",
                evidence=f"MX records present ({len(data['records']['MX'])}); no v=spf1 TXT record found.",
                remediation="Publish an SPF TXT record listing authorized outbound mail relays ending in '-all' or '~all'.",
                references=["https://datatracker.ietf.org/doc/html/rfc7208"],
            )
        )

    # Check _dmarc.<hostname>
    try:
        dmarc_ans = resolver.resolve(f"_dmarc.{hostname}", "TXT")
        dmarc_txts = [a.to_text().strip('"') for a in dmarc_ans if "v=dmarc1" in a.to_text().lower()]
        if dmarc_txts:
            data["dmarc"] = dmarc_txts[0]
            if "p=none" in dmarc_txts[0].lower():
                findings.append(
                    Finding(
                        title="DMARC Policy Set to Monitor-Only (p=none)",
                        severity=Severity.INFO,
                        confidence=Confidence.CONFIRMED,
                        category="DNS & Email Security",
                        module="dns_analyzer",
                        affected_asset=f"_dmarc.{hostname}",
                        description="DMARC is configured in monitoring mode (p=none), so spoofed messages are not quarantined or rejected.",
                        evidence=dmarc_txts[0],
                        remediation="Review DMARC aggregate reports and transition to 'p=quarantine' or 'p=reject' once legitimate senders are aligned.",
                        references=["https://datatracker.ietf.org/doc/html/rfc7489"],
                    )
                )
    except Exception:
        if data["records"].get("MX"):
            findings.append(
                Finding(
                    title="Missing DMARC Record on Mail-Enabled Domain",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    category="DNS & Email Security",
                    module="dns_analyzer",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    cwe="CWE-290",
                    affected_asset=f"_dmarc.{hostname}",
                    description="No _dmarc TXT record was found for a domain advertising MX mail servers.",
                    evidence=f"DNS lookup for _dmarc.{hostname} returned no DMARC record.",
                    remediation="Publish a DMARC record starting with 'v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>' after alignment verification.",
                    references=["https://datatracker.ietf.org/doc/html/rfc7489"],
                )
            )

    # CAA record check
    data["caa_present"] = bool(data["records"].get("CAA"))
    if not data["caa_present"] and data["records"].get("A"):
        findings.append(
            Finding(
                title="No DNS CAA Record Configured",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                category="DNS & Email Security",
                module="dns_analyzer",
                affected_asset=hostname,
                description="No Certification Authority Authorization (CAA) record was found, meaning any public CA may issue certificates for this domain.",
                evidence=f"CAA query for {hostname} returned empty.",
                remediation="Add DNS CAA records restricting certificate issuance to approved CAs (e.g., 0 issue \"letsencrypt.org\").",
                references=["https://datatracker.ietf.org/doc/html/rfc8659"],
            )
        )

    # Check DNSSEC DS record indicator
    try:
        ds_ans = resolver.resolve(hostname, "DS")
        data["dnssec_ds_present"] = bool(ds_ans)
    except Exception:
        data["dnssec_ds_present"] = False

    return data, findings
