"""Module D: Passive Reconnaissance & Asset Inventory.

Uses strictly passive/public sources:
- Certificate Transparency logs (crt.sh) for subdomain discovery
- Collected DNS records & website technology markers
- Best-effort IP mapping for discovered assets (capped to remain polite)
"""

from __future__ import annotations

import ipaddress
import socket
import time
from typing import Any, Callable, Dict, List, Optional

import requests

from core.models import Finding


def _extract_registrable_domain(hostname: str) -> Optional[str]:
    """Return base domain for CT-log querying (skips IPs and localhost)."""
    host = hostname.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    if host == "localhost" or "." not in host:
        return None
    parts = host.split(".")
    # Simple conservative heuristic for multi-label ccTLDs like .co.uk
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "ac", "gov", "edu"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def run_reconnaissance(
    hostname: str,
    dns_info: Dict[str, Any],
    website_info: Dict[str, Any],
    ip_info: Dict[str, Any],
    enable_external_osint: bool = True,
    timeout: float = 8.0,
    log_cb: Optional[Callable[[str], None]] = None,
) -> tuple[Dict[str, Any], List[Finding]]:
    """Perform passive subdomain discovery and build a unified asset inventory."""
    def _log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    findings: List[Finding] = []
    base_domain = _extract_registrable_domain(hostname)

    data: Dict[str, Any] = {
        "hostname": hostname,
        "base_domain": base_domain or hostname,
        "subdomains": [],
        "subdomain_source": "crt.sh (Certificate Transparency)",
        "domain_ip_map": {},
        "technologies": list(website_info.get("technologies", []) or []),
        "asset_inventory": [],
        "notes": [],
    }

    # Always add primary host to asset inventory
    primary_ips = list(ip_info.get("resolved_ips", []) or dns_info.get("records", {}).get("A", []) or [])
    if primary_ips:
        data["domain_ip_map"][hostname] = primary_ips
    data["asset_inventory"].append(
        {
            "hostname": hostname,
            "ips": primary_ips,
            "type": "primary_target",
            "source": "User Scope / DNS",
        }
    )

    # Include mail/nameserver hosts from DNS records
    for ns in (dns_info.get("records", {}).get("NS", []) or [])[:6]:
        ns_clean = ns.rstrip(".")
        data["asset_inventory"].append(
            {"hostname": ns_clean, "ips": [], "type": "nameserver", "source": "DNS NS"}
        )
    for mx in (dns_info.get("records", {}).get("MX", []) or [])[:6]:
        mx_parts = mx.split()
        mx_host = mx_parts[-1].rstrip(".") if mx_parts else mx
        data["asset_inventory"].append(
            {"hostname": mx_host, "ips": [], "type": "mail_server", "source": "DNS MX"}
        )

    if not enable_external_osint:
        data["notes"].append("External OSINT (crt.sh) disabled in Settings.")
        return data, findings

    if not base_domain:
        data["notes"].append("Passive subdomain discovery skipped for IP literal or localhost target.")
        return data, findings

    _log(f"[RECON] Querying passive Certificate Transparency logs (crt.sh) for *.{base_domain}...")
    subdomains: set[str] = set()
    try:
        resp = requests.get(
            "https://crt.sh/",
            params={"q": f"%.{base_domain}", "output": "json"},
            timeout=timeout,
            headers={"User-Agent": "CYBERSCOPE-Passive-Recon/1.0"},
        )
        if resp.status_code == 200:
            entries = resp.json()
            if isinstance(entries, list):
                for entry in entries[:400]:
                    name_val = str(entry.get("name_value", ""))
                    for line in name_val.splitlines():
                        clean = line.strip().lower().lstrip("*.").rstrip(".")
                        if clean and clean.endswith(base_domain) and " " not in clean:
                            subdomains.add(clean)
            _log(f"[RECON] Passive CT logs returned {len(subdomains)} unique hostname(s).")
        else:
            data["notes"].append(f"crt.sh returned HTTP {resp.status_code}; passive CT results unavailable.")
    except Exception as exc:
        data["notes"].append(f"crt.sh query unavailable ({exc.__class__.__name__}).")
        _log(f"[RECON] crt.sh unavailable: {exc.__class__.__name__}")

    sorted_subs = sorted(subdomains)[:40]
    data["subdomains"] = sorted_subs

    # Polite DNS resolution on up to 12 discovered subdomains for IP-domain relationship map
    for sub in sorted_subs[:12]:
        ips: List[str] = []
        try:
            infos = socket.getaddrinfo(sub, None, type=socket.SOCK_STREAM)
            ips = sorted({i[4][0] for i in infos})[:4]
        except socket.gaierror:
            pass
        if ips:
            data["domain_ip_map"][sub] = ips
        if sub != hostname:
            data["asset_inventory"].append(
                {
                    "hostname": sub,
                    "ips": ips,
                    "type": "subdomain",
                    "source": "crt.sh CT Logs",
                }
            )
        time.sleep(0.05)

    for sub in sorted_subs[12:]:
        if sub != hostname:
            data["asset_inventory"].append(
                {
                    "hostname": sub,
                    "ips": [],
                    "type": "subdomain",
                    "source": "crt.sh CT Logs (unresolved)",
                }
            )

    return data, findings
