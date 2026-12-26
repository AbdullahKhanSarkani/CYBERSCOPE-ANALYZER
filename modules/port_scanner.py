"""Module B (part 2): Safe, rate-limited TCP connect & optional Nmap -sV scanner.

Ethical safeguards:
- Standard OS TCP connect() only (NO stealth/SYN/FIN/ACK/fragment evasion scans).
- Conservative concurrency cap & inter-probe delay.
- Optional Nmap integration restricted strictly to authorized targets using safe
  flags ``-sT -sV --version-light -Pn`` (no NSE exploit scripts, no OS aggression).
"""

from __future__ import annotations

import shutil
import socket
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Dict, List, Optional

from core.models import Confidence, Finding, Severity
from core.target_validation import parse_port_spec

COMMON_SERVICES: Dict[int, tuple[str, Optional[Severity], str]] = {
    21: ("FTP", Severity.MEDIUM, "Cleartext file transfer protocol; prefer SFTP/FTPS."),
    22: ("SSH", Severity.INFO, "Secure Shell administration service exposed; ensure key-based auth and MFA."),
    23: ("Telnet", Severity.HIGH, "Unencrypted remote administration protocol; disable and replace with SSH."),
    25: ("SMTP", Severity.INFO, "Mail transfer service detected; verify relay restrictions and TLS."),
    53: ("DNS", Severity.INFO, "DNS service detected; verify recursion is disabled for public clients."),
    80: ("HTTP", Severity.INFO, "Unencrypted HTTP web service; ensure redirect to HTTPS."),
    110: ("POP3", Severity.MEDIUM, "Cleartext email retrieval; prefer POP3S (995)."),
    135: ("MSRPC", Severity.MEDIUM, "Windows RPC endpoint exposed; restrict to internal management networks."),
    139: ("NetBIOS", Severity.MEDIUM, "Legacy NetBIOS file sharing exposed; block at network perimeter."),
    143: ("IMAP", Severity.MEDIUM, "Cleartext email access; prefer IMAPS (993)."),
    443: ("HTTPS", Severity.INFO, "TLS-encrypted web service."),
    445: ("SMB", Severity.HIGH, "SMB file sharing exposed; should never be exposed directly to untrusted networks."),
    465: ("SMTPS", Severity.INFO, "TLS-wrapped SMTP service."),
    587: ("SMTP-Submission", Severity.INFO, "Mail submission service; enforce STARTTLS and authentication."),
    993: ("IMAPS", Severity.INFO, "TLS-wrapped IMAP service."),
    995: ("POP3S", Severity.INFO, "TLS-wrapped POP3 service."),
    1433: ("MSSQL", Severity.HIGH, "Database port exposed; restrict access via firewall/VPN."),
    3306: ("MySQL/MariaDB", Severity.HIGH, "Database port exposed; restrict access via firewall/VPN."),
    3389: ("RDP", Severity.HIGH, "Remote Desktop exposed; protect behind VPN/ZTNA and enforce NLA + MFA."),
    5432: ("PostgreSQL", Severity.HIGH, "Database port exposed; restrict access via firewall/VPN."),
    5900: ("VNC", Severity.HIGH, "VNC remote desktop exposed; restrict behind VPN and enforce strong auth."),
    6379: ("Redis", Severity.CRITICAL, "Redis datastore port exposed; Redis should never be directly internet-accessible."),
    8000: ("HTTP-Alt", Severity.INFO, "Alternate HTTP service detected."),
    8080: ("HTTP-Proxy/Alt", Severity.INFO, "Alternate HTTP/proxy service detected."),
    8443: ("HTTPS-Alt", Severity.INFO, "Alternate HTTPS service detected."),
    9200: ("Elasticsearch", Severity.HIGH, "Search/analytics API exposed; ensure authentication and network isolation."),
    27017: ("MongoDB", Severity.HIGH, "MongoDB datastore port exposed; restrict network access and enable auth."),
}


def find_nmap_binary() -> Optional[str]:
    """Locate nmap executable if installed on Windows/Linux/macOS."""
    path = shutil.which("nmap")
    if path:
        return path
    import os

    for candidate in (
        r"C:\Program Files (x86)\Nmap\nmap.exe",
        r"C:\Program Files\Nmap\nmap.exe",
    ):
        if os.path.exists(candidate):
            return candidate
    return None


def _grab_banner(sock: socket.socket, port: int) -> str:
    """Safely read an initial service banner without sending exploit probes."""
    try:
        sock.settimeout(1.5)
        if port in (80, 8000, 8080):
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        raw = sock.recv(256)
        text = raw.decode("utf-8", errors="ignore").strip()
        first_line = text.splitlines()[0] if text else ""
        return first_line[:120]
    except Exception:
        return ""


def _probe_tcp_port(target_ip: str, port: int, timeout: float, delay: float) -> Optional[Dict[str, Any]]:
    """Perform one standard TCP connect() check."""
    if delay > 0:
        time.sleep(delay)
    af = socket.AF_INET6 if ":" in target_ip else socket.AF_INET
    start = time.perf_counter()
    try:
        with socket.socket(af, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            rc = sock.connect_ex((target_ip, port))
            if rc == 0:
                latency_ms = round((time.perf_counter() - start) * 1000, 1)
                banner = _grab_banner(sock, port)
                svc_name = COMMON_SERVICES.get(port, ("Unknown", None, ""))[0]
                return {
                    "port": port,
                    "protocol": "tcp",
                    "state": "open",
                    "service": svc_name,
                    "version": "",
                    "banner": banner,
                    "latency_ms": latency_ms,
                    "source": "socket-connect",
                }
    except OSError:
        return None
    return None


def _run_nmap_service_scan(
    nmap_bin: str,
    target_ip: str,
    ports: List[int],
    timeout_sec: float = 90.0,
) -> tuple[List[Dict[str, Any]], Optional[str]]:
    """Run safe Nmap TCP connect + light version detection (-sT -sV --version-light)."""
    port_arg = ",".join(str(p) for p in ports)
    cmd = [
        nmap_bin,
        "-sT",
        "-sV",
        "--version-light",
        "-Pn",
        "-T3",  # Normal polite timing (not aggressive/insane)
        "--open",
        "-p",
        port_arg,
        "-oX",
        "-",
        target_ip,
    ]
    if ":" in target_ip:
        cmd.insert(1, "-6")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            shell=False,
        )
        if proc.returncode != 0:
            return [], (proc.stderr or "Nmap exited with non-zero status.").strip()[:200]
        results: List[Dict[str, Any]] = []
        root = ET.fromstring(proc.stdout)
        for port_el in root.findall(".//port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.attrib.get("state") != "open":
                continue
            port_num = int(port_el.attrib["portid"])
            svc_el = port_el.find("service")
            svc_name = svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown"
            product = svc_el.attrib.get("product", "") if svc_el is not None else ""
            ver = svc_el.attrib.get("version", "") if svc_el is not None else ""
            extra = svc_el.attrib.get("extrainfo", "") if svc_el is not None else ""
            version_str = " ".join(p for p in (product, ver, extra) if p).strip()
            results.append(
                {
                    "port": port_num,
                    "protocol": port_el.attrib.get("protocol", "tcp"),
                    "state": "open",
                    "service": svc_name,
                    "version": version_str,
                    "banner": version_str,
                    "latency_ms": None,
                    "source": "nmap-sV",
                }
            )
        return sorted(results, key=lambda r: r["port"]), None
    except subprocess.TimeoutExpired:
        return [], "Nmap scan timed out under conservative time limit."
    except Exception as exc:
        return [], f"Nmap parsing/execution error: {exc.__class__.__name__}"


def scan_ports(
    target_ip: str,
    port_spec: str,
    timeout: float = 2.5,
    rate_limit_delay: float = 0.05,
    max_workers: int = 4,
    enable_nmap: bool = True,
    cancel_event: Optional[threading.Event] = None,
    log_cb: Optional[Callable[[str], None]] = None,
) -> tuple[Dict[str, Any], List[Finding]]:
    """Scan an explicitly authorized IP on a capped list of TCP ports safely."""
    def _log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    findings: List[Finding] = []
    ports, warnings = parse_port_spec(port_spec, max_ports=128)
    nmap_bin = find_nmap_binary() if enable_nmap else None

    data: Dict[str, Any] = {
        "target_ip": target_ip,
        "ports_requested": len(ports),
        "ports_list": ports,
        "open_ports": [],
        "closed_or_filtered_count": 0,
        "nmap_available": bool(nmap_bin),
        "method": "socket-connect",
        "warnings": warnings,
        "exposure_summary": "Low",
    }

    if not ports:
        data["error"] = "No valid TCP ports specified."
        return data, findings

    for w in warnings:
        _log(f"[PORTS] Warning: {w}")

    open_ports: List[Dict[str, Any]] = []
    if nmap_bin:
        _log(f"[PORTS] Nmap detected ({nmap_bin}); running authorized safe scan (-sT -sV --version-light -T3)...")
        nmap_res, err = _run_nmap_service_scan(nmap_bin, target_ip, ports)
        if err is None:
            open_ports = nmap_res
            data["method"] = "nmap -sT -sV --version-light"
        else:
            _log(f"[PORTS] Nmap fallback ({err}); using Python TCP connect scanner.")
            data["warnings"].append(f"Nmap unavailable/failed: {err}")

    if data["method"] == "socket-connect":
        _log(f"[PORTS] Scanning {len(ports)} TCP port(s) on {target_ip} (workers={max_workers}, conservative rate)...")
        workers = max(1, min(max_workers, 8))
        probe_timeout = max(0.5, min(timeout, 3.0))
        probe_delay = max(0.02, min(rate_limit_delay, 0.5))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(_probe_tcp_port, target_ip, p, probe_timeout, probe_delay): p
                for p in ports
            }
            for fut in as_completed(futures):
                if cancel_event and cancel_event.is_set():
                    _log("[PORTS] Cancellation requested; stopping port checks.")
                    break
                res = fut.result()
                if res:
                    open_ports.append(res)
                    _log(f"[PORTS] Open: {res['port']}/tcp ({res['service']})")
        open_ports.sort(key=lambda r: r["port"])

    data["open_ports"] = open_ports
    data["closed_or_filtered_count"] = max(0, len(ports) - len(open_ports))

    # Classify exposure & generate evidence-backed findings for sensitive exposed ports
    high_risk_found = False
    for entry in open_ports:
        p = entry["port"]
        if p in COMMON_SERVICES:
            svc_name, risk_sev, rationale = COMMON_SERVICES[p]
            if risk_sev and risk_sev.rank >= Severity.MEDIUM.rank:
                high_risk_found = high_risk_found or risk_sev.rank >= Severity.HIGH.rank
                evidence = f"TCP {target_ip}:{p} accepted connection (service={entry['service']}"
                if entry.get("banner"):
                    evidence += f", banner='{entry['banner'][:90]}'"
                evidence += ")."
                findings.append(
                    Finding(
                        title=f"Exposed Network Service: {svc_name} (Port {p}/tcp)",
                        severity=risk_sev,
                        confidence=Confidence.CONFIRMED,
                        category="Network Exposure",
                        module="port_scanner",
                        owasp_category="A05:2021 - Security Misconfiguration",
                        cwe="CWE-284",
                        affected_asset=f"{target_ip}:{p}",
                        description=rationale,
                        evidence=evidence,
                        remediation=f"Confirm whether port {p}/tcp ({svc_name}) must be reachable. Restrict via firewall ACLs, VPN, or disable if unused.",
                    )
                )

    if high_risk_found:
        data["exposure_summary"] = "High"
    elif len(open_ports) >= 5:
        data["exposure_summary"] = "Moderate"
    elif open_ports:
        data["exposure_summary"] = "Low"
    else:
        data["exposure_summary"] = "Minimal"

    _log(f"[PORTS] Completed: {len(open_ports)} open port(s) out of {len(ports)} checked.")
    return data, findings
