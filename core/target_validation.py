"""Target normalization, scope enforcement, and ethical safety checks.

All scans must pass validation before any network packet is emitted.
Private, loopback, link-local, multicast, and reserved IP ranges are blocked
by default unless the operator explicitly enables Authorized Lab Mode.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
import re
import socket
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from urllib.parse import urlparse

from config.settings import AppConfig, LOGS_DIR

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)

# Schemes permitted for web checks
ALLOWED_SCHEMES = {"http", "https"}


def get_audit_logger() -> logging.Logger:
    """Return dedicated append-only file logger for scan authorization audits."""
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("cyberscope.audit")
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        fh = logging.FileHandler(LOGS_DIR / "audit.log", encoding="utf-8")
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S%z",
        )
        fh.setFormatter(formatter)
        logger.addHandler(fh)
        logger.propagate = False
    return logger


@dataclass
class TargetValidationResult:
    """Structured result of target validation and scope checks."""

    valid: bool
    raw_input: str
    normalized_target: str = ""
    target_type: str = ""  # "url", "domain", "ipv4", "ipv6"
    hostname: str = ""
    scheme: str = "https"
    port: Optional[int] = None
    resolved_ips: List[str] = field(default_factory=list)
    is_private_or_local: bool = False
    in_scope: bool = False
    error_message: str = ""
    warnings: List[str] = field(default_factory=list)


def _is_ip_restricted(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check if an IP falls into private, loopback, link-local, multicast, or reserved space."""
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _matches_allowlist_entry(
    hostname: str,
    resolved_ips: List[str],
    entry: str,
) -> bool:
    """Check whether target hostname or any resolved IP matches one allowlist pattern."""
    pattern = entry.strip().lower()
    if not pattern:
        return False

    host_l = hostname.lower().rstrip(".")

    # Strip URL prefix if user entered full URL in allowlist
    if "://" in pattern:
        parsed = urlparse(pattern)
        pattern = (parsed.hostname or "").lower().rstrip(".")
        if not pattern:
            return False

    # CIDR match against resolved IPs or literal IP hostname
    if "/" in pattern:
        try:
            network = ipaddress.ip_network(pattern, strict=False)
            candidates = list(resolved_ips)
            try:
                candidates.append(str(ipaddress.ip_address(host_l)))
            except ValueError:
                pass
            for ip_str in candidates:
                try:
                    if ipaddress.ip_address(ip_str) in network:
                        return True
                except ValueError:
                    continue
            return False
        except ValueError:
            pass

    # Exact IP match
    try:
        target_ip = ipaddress.ip_address(pattern)
        for ip_str in resolved_ips + [host_l]:
            try:
                if ipaddress.ip_address(ip_str) == target_ip:
                    return True
            except ValueError:
                continue
        return False
    except ValueError:
        pass

    # Wildcard domain match (e.g., *.example.com matches app.example.com and example.com)
    if pattern.startswith("*."):
        base_domain = pattern[2:]
        return host_l == base_domain or host_l.endswith("." + base_domain)

    # Exact or glob hostname match
    return host_l == pattern or fnmatch.fnmatch(host_l, pattern)


def is_target_in_scope(
    hostname: str,
    resolved_ips: List[str],
    allowlist: List[str],
) -> bool:
    """Return True if hostname/IP matches any rule in allowlist."""
    return any(_matches_allowlist_entry(hostname, resolved_ips, rule) for rule in allowlist)


def parse_port_spec(spec: str, max_ports: int = 128) -> Tuple[List[int], List[str]]:
    """Safely parse comma-separated ports and small ranges (e.g., ``80,443,8000-8010``).

    Enforces a conservative cap ``max_ports`` to prevent abusive/noisy full-range sweeps.
    """
    ports: set[int] = set()
    warnings: List[str] = []
    tokens = [t.strip() for t in spec.split(",") if t.strip()]
    for token in tokens:
        if "-" in token:
            parts = token.split("-", 1)
            try:
                start, end = int(parts[0]), int(parts[1])
            except ValueError:
                warnings.append(f"Ignored invalid port range '{token}'.")
                continue
            if start < 1 or end > 65535 or start > end:
                warnings.append(f"Ignored out-of-bounds port range '{token}'.")
                continue
            span = end - start + 1
            if span > max_ports:
                warnings.append(
                    f"Range '{token}' exceeds conservative cap ({max_ports}); truncated."
                )
                end = start + max_ports - 1
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(token)
                if 1 <= port <= 65535:
                    ports.add(port)
                else:
                    warnings.append(f"Ignored out-of-range port '{port}'.")
            except ValueError:
                warnings.append(f"Ignored invalid port token '{token}'.")

    sorted_ports = sorted(ports)
    if len(sorted_ports) > max_ports:
        warnings.append(
            f"Port list capped at {max_ports} ports for safe, conservative scanning."
        )
        sorted_ports = sorted_ports[:max_ports]
    return sorted_ports, warnings


def validate_target(
    raw_input: str,
    config: AppConfig,
    resolve_dns: bool = True,
) -> TargetValidationResult:
    """Validate, normalize, and check scope/safety rules for a scan target."""
    cleaned = (raw_input or "").strip()
    if not cleaned:
        return TargetValidationResult(
            valid=False,
            raw_input=raw_input,
            error_message="Please enter a target domain, URL, or IP address.",
        )

    if any(ch in cleaned for ch in ("\n", "\r", "\t", "\x00")):
        return TargetValidationResult(
            valid=False,
            raw_input=raw_input,
            error_message="Target contains illegal control characters.",
        )

    if " " in cleaned:
        return TargetValidationResult(
            valid=False,
            raw_input=raw_input,
            error_message="Target must be a single URL, domain, or IP address (no spaces).",
        )

    scheme = "https"
    explicit_scheme = False
    port: Optional[int] = None
    target_type = ""
    hostname = ""
    normalized = cleaned
    warnings: List[str] = []

    if "://" in cleaned:
        explicit_scheme = True
        parsed = urlparse(cleaned)
        if parsed.scheme.lower() not in ALLOWED_SCHEMES:
            return TargetValidationResult(
                valid=False,
                raw_input=raw_input,
                error_message=f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed.",
            )
        scheme = parsed.scheme.lower()
        hostname = (parsed.hostname or "").strip().rstrip(".")
        port = parsed.port
        if not hostname:
            return TargetValidationResult(
                valid=False,
                raw_input=raw_input,
                error_message="Could not extract a valid hostname from the URL.",
            )
        target_type = "url"
        # Reconstruct clean normalized URL without credentials/fragments
        if parsed.username or parsed.password:
            warnings.append("Embedded credentials in URL were stripped for safety.")
        netloc = f"[{hostname}]" if ":" in hostname else hostname
        if port:
            netloc = f"{netloc}:{port}"
        path = parsed.path or ""
        normalized = f"{scheme}://{netloc}{path}"
    else:
        # Handle host:port for IPv4 or domain (not raw IPv6)
        candidate = cleaned.strip("/")
        if candidate.startswith("[") and "]" in candidate:
            inner, _, rest = candidate[1:].partition("]")
            hostname = inner
            if rest.startswith(":"):
                try:
                    port = int(rest[1:])
                except ValueError:
                    return TargetValidationResult(
                        valid=False,
                        raw_input=raw_input,
                        error_message="Invalid port specified after IPv6 address.",
                    )
        else:
            # Check raw IP first (handles IPv6 without brackets)
            try:
                ipaddress.ip_address(candidate)
                hostname = candidate
            except ValueError:
                if ":" in candidate and candidate.count(":") == 1:
                    host_part, port_part = candidate.split(":", 1)
                    if port_part.isdigit():
                        hostname = host_part.rstrip(".")
                        port = int(port_part)
                    else:
                        hostname = candidate.rstrip(".")
                else:
                    hostname = candidate.rstrip(".")

    if port is not None and not (1 <= port <= 65535):
        return TargetValidationResult(
            valid=False,
            raw_input=raw_input,
            error_message=f"Port {port} is outside the valid TCP range (1–65535).",
        )

    # Classify hostname as IPv4, IPv6, or domain
    ip_obj: Optional[ipaddress.IPv4Address | ipaddress.IPv6Address] = None
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if not target_type:
            target_type = "ipv6" if ip_obj.version == 6 else "ipv4"
        normalized = f"[{ip_obj}]" if (target_type == "ipv6" and port) else (
            f"{ip_obj}:{port}" if (target_type == "ipv4" and port) else str(ip_obj)
        )
        if explicit_scheme:
            target_type = "url"
            netloc = f"[{ip_obj}]" if ip_obj.version == 6 else str(ip_obj)
            if port:
                netloc = f"{netloc}:{port}"
            normalized = f"{scheme}://{netloc}{urlparse(cleaned).path or ''}"
    except ValueError:
        is_localhost = hostname.lower() == "localhost"
        if not is_localhost and not _HOSTNAME_RE.match(hostname):
            return TargetValidationResult(
                valid=False,
                raw_input=raw_input,
                error_message=f"'{hostname}' is not a valid domain name or IP address.",
            )
        if not target_type:
            target_type = "domain"
            normalized = f"{hostname.lower()}:{port}" if port else hostname.lower()
        hostname = hostname.lower()

    # Resolve IPs for scope & private-network guard
    resolved_ips: List[str] = []
    if ip_obj is not None:
        resolved_ips = [str(ip_obj)]
    elif resolve_dns:
        try:
            infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
            seen: set[str] = set()
            for info in infos:
                addr = info[4][0]
                if addr not in seen:
                    seen.add(addr)
                    resolved_ips.append(addr)
        except socket.gaierror:
            warnings.append(
                f"DNS resolution for '{hostname}' did not return an IP address right now."
            )

    # Private / internal / loopback guard
    is_private_or_local = hostname == "localhost"
    for ip_str in resolved_ips:
        try:
            if _is_ip_restricted(ipaddress.ip_address(ip_str)):
                is_private_or_local = True
                break
        except ValueError:
            continue

    if is_private_or_local and not config.allow_private_networks:
        return TargetValidationResult(
            valid=False,
            raw_input=raw_input,
            normalized_target=normalized,
            target_type=target_type,
            hostname=hostname,
            scheme=scheme,
            port=port,
            resolved_ips=resolved_ips,
            is_private_or_local=True,
            in_scope=False,
            error_message=(
                f"Target '{hostname}' resolves to a private, loopback, or reserved network address. "
                "Scanning internal networks is blocked by default. Enable 'Authorized Lab Mode' in "
                "Settings if this is an explicitly authorized local test environment."
            ),
            warnings=warnings,
        )

    if is_private_or_local and config.allow_private_networks:
        warnings.append(
            "Authorized Lab Mode active: scanning private/loopback target."
        )

    # Scope allowlist check
    in_scope = True
    if config.enforce_scope_allowlist:
        if not config.scope_allowlist:
            return TargetValidationResult(
                valid=False,
                raw_input=raw_input,
                normalized_target=normalized,
                target_type=target_type,
                hostname=hostname,
                scheme=scheme,
                port=port,
                resolved_ips=resolved_ips,
                is_private_or_local=is_private_or_local,
                in_scope=False,
                error_message=(
                    "Strict Scope Enforcement is enabled, but the scope allowlist is empty. "
                    "Add authorized domains, IPs, or CIDRs in Settings."
                ),
                warnings=warnings,
            )
        in_scope = is_target_in_scope(hostname, resolved_ips, config.scope_allowlist)
        if not in_scope:
            return TargetValidationResult(
                valid=False,
                raw_input=raw_input,
                normalized_target=normalized,
                target_type=target_type,
                hostname=hostname,
                scheme=scheme,
                port=port,
                resolved_ips=resolved_ips,
                is_private_or_local=is_private_or_local,
                in_scope=False,
                error_message=(
                    f"Target '{hostname}' is OUTSIDE the configured authorized scope allowlist. "
                    "Update the scope allowlist in Settings only for explicitly authorized targets."
                ),
                warnings=warnings,
            )

    return TargetValidationResult(
        valid=True,
        raw_input=raw_input,
        normalized_target=normalized,
        target_type=target_type,
        hostname=hostname,
        scheme=scheme,
        port=port,
        resolved_ips=resolved_ips,
        is_private_or_local=is_private_or_local,
        in_scope=in_scope,
        warnings=warnings,
    )


def log_authorization(
    target: str,
    profile: str,
    authorized_by: str,
    scope_note: str,
    approved: bool,
) -> None:
    """Record explicit authorization decision in the persistent audit log."""
    logger = get_audit_logger()
    status = "APPROVED" if approved else "DENIED"
    logger.info(
        "AUTH_%s | target=%s | profile=%s | analyst=%s | note=%s",
        status,
        target,
        profile,
        authorized_by or "unknown",
        (scope_note or "").replace("\n", " "),
    )
