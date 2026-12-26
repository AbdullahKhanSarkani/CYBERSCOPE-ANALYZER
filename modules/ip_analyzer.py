"""Module B (part 1): IP & Network Intelligence Analyzer."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
from typing import Any, Callable, Dict, List, Optional

import requests

try:
    import whois as pywhois

    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False

from core.models import Finding


def _classify_ip(ip_str: str) -> Dict[str, Any]:
    """Return RFC/structural properties for an IPv4 or IPv6 address."""
    obj = ipaddress.ip_address(ip_str)
    return {
        "ip": str(obj),
        "version": obj.version,
        "is_private": obj.is_private,
        "is_global": obj.is_global,
        "is_loopback": obj.is_loopback,
        "is_link_local": obj.is_link_local,
        "is_multicast": obj.is_multicast,
        "is_reserved": obj.is_reserved,
        "reverse_pointer": obj.reverse_pointer,
    }


def _safe_ping(host: str, timeout_sec: float = 3.0) -> Dict[str, Any]:
    """Send a single ICMP echo request using the OS ping binary (safe, no shell=True)."""
    is_win = platform.system().lower().startswith("win")
    ms_timeout = max(500, int(timeout_sec * 1000))
    cmd = (
        ["ping", "-n", "1", "-w", str(ms_timeout), host]
        if is_win
        else ["ping", "-c", "1", "-W", str(max(1, int(timeout_sec))), host]
    )
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec + 3.0,
            shell=False,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        latency_match = re.search(r"time[=<]\s*([\d.]+)\s*ms", out, re.IGNORECASE)
        return {
            "reachable": proc.returncode == 0,
            "latency_ms": float(latency_match.group(1)) if latency_match else None,
            "method": "ICMP ping",
            "note": "Responded to ICMP echo" if proc.returncode == 0 else "No ICMP reply (may be filtered by firewall)",
        }
    except Exception as exc:
        return {
            "reachable": None,
            "latency_ms": None,
            "method": "ICMP ping",
            "note": f"Ping unavailable: {exc.__class__.__name__}",
        }


def _lookup_geolocation(ip_str: str, timeout: float = 5.0) -> Dict[str, Any]:
    """Look up public IP geolocation via ip-api.com (no credentials, legitimate public API)."""
    try:
        obj = ipaddress.ip_address(ip_str)
        if obj.is_private or obj.is_loopback or obj.is_link_local or obj.is_reserved:
            return {"status": "skipped", "reason": "Private or loopback address has no public geolocation."}
    except ValueError:
        return {"status": "error", "reason": "Invalid IP format."}

    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip_str}",
            params={"fields": "status,message,country,countryCode,regionName,city,isp,org,as,lat,lon,timezone"},
            timeout=timeout,
        )
        payload = resp.json()
        if payload.get("status") == "success":
            return payload
        return {"status": "unavailable", "reason": payload.get("message", "Lookup returned no data")}
    except Exception as exc:
        return {"status": "unavailable", "reason": f"Geolocation API unreachable ({exc.__class__.__name__})"}


def _lookup_whois(target: str) -> Dict[str, Any]:
    """Perform best-effort WHOIS lookup for public domain names."""
    if not HAS_WHOIS:
        return {"available": False, "reason": "python-whois package not installed."}
    try:
        ipaddress.ip_address(target)
        return {"available": False, "reason": "WHOIS domain lookup skipped for literal IP; use RDAP/RIR for IP blocks."}
    except ValueError:
        pass
    if target == "localhost":
        return {"available": False, "reason": "WHOIS not applicable for localhost."}

    try:
        w = pywhois.whois(target)

        def _fmt(val: Any) -> Any:
            if isinstance(val, list):
                return [str(v) for v in val[:8]]
            if val is None:
                return None
            return str(val)

        return {
            "available": True,
            "domain_name": _fmt(w.get("domain_name")),
            "registrar": _fmt(w.get("registrar")),
            "creation_date": _fmt(w.get("creation_date")),
            "expiration_date": _fmt(w.get("expiration_date")),
            "updated_date": _fmt(w.get("updated_date")),
            "name_servers": _fmt(w.get("name_servers")),
            "org": _fmt(w.get("org")),
            "country": _fmt(w.get("country")),
            "status": _fmt(w.get("status")),
        }
    except Exception as exc:
        return {"available": False, "reason": f"WHOIS query failed or rate-limited ({exc.__class__.__name__})"}


def analyze_ip(
    hostname: str,
    resolved_ips: List[str],
    geolocation_enabled: bool = True,
    timeout: float = 5.0,
    log_cb: Optional[Callable[[str], None]] = None,
) -> tuple[Dict[str, Any], List[Finding]]:
    """Analyze IPv4/IPv6 properties, rDNS, connectivity, geolocation, and WHOIS."""
    def _log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    findings: List[Finding] = []
    data: Dict[str, Any] = {
        "hostname": hostname,
        "resolved_ips": list(resolved_ips),
        "primary_ip": None,
        "ip_details": [],
        "reverse_dns": {},
        "ping": {},
        "geolocation": {},
        "whois": {},
    }

    if not resolved_ips:
        try:
            infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
            seen: set[str] = set()
            for info in infos:
                addr = info[4][0]
                if addr not in seen:
                    seen.add(addr)
                    resolved_ips.append(addr)
            data["resolved_ips"] = list(resolved_ips)
        except socket.gaierror as exc:
            _log(f"[IP] Resolution failed for {hostname}: {exc}")
            data["error"] = str(exc)
            return data, findings

    for ip_str in resolved_ips[:8]:
        try:
            data["ip_details"].append(_classify_ip(ip_str))
        except ValueError:
            continue
        try:
            host, aliases, _ = socket.gethostbyaddr(ip_str)
            data["reverse_dns"][ip_str] = [host] + [a for a in aliases if a != host]
        except Exception:
            data["reverse_dns"][ip_str] = []

    if resolved_ips:
        primary = resolved_ips[0]
        data["primary_ip"] = primary
        _log(f"[IP] Primary IP: {primary} ({len(resolved_ips)} total)")
        data["ping"] = _safe_ping(primary, timeout_sec=min(timeout, 3.0))
        _log(f"[IP] Ping: {data['ping'].get('note')}")
        if geolocation_enabled:
            _log(f"[IP] Checking geolocation for {primary}...")
            data["geolocation"] = _lookup_geolocation(primary, timeout=timeout)
        else:
            data["geolocation"] = {"status": "disabled", "reason": "Geolocation disabled in Settings."}

    _log(f"[IP] Running WHOIS lookup for {hostname}...")
    data["whois"] = _lookup_whois(hostname)

    return data, findings
