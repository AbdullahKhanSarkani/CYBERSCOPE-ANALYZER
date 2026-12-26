"""Core scan orchestrator executing authorized CYBERSCOPE modules safely."""

from __future__ import annotations

import threading
import time
from typing import Callable, List, Optional

from config.settings import AppConfig
from core.models import Finding, ScanProfile, ScanResult, utc_now_iso
from core.risk_engine import calculate_security_score, deduplicate_findings
from core.target_validation import log_authorization, validate_target
from database.database import CyberScopeDB
from modules.dns_analyzer import analyze_dns
from modules.ip_analyzer import analyze_ip
from modules.port_scanner import scan_ports
from modules.reconnaissance import run_reconnaissance
from modules.ssl_analyzer import analyze_ssl
from modules.vulnerability_checker import run_vulnerability_checks
from modules.website_analyzer import analyze_website


class ScannerEngine:
    """Runs authorized reconnaissance and posture checks with progress & cancellation."""

    def __init__(self, config: AppConfig, db: Optional[CyberScopeDB] = None) -> None:
        self.config = config
        self.db = db

    def run_scan(
        self,
        raw_target: str,
        profile: ScanProfile | str = ScanProfile.FULL,
        authorized_by: str = "",
        scope_note: str = "",
        port_spec: Optional[str] = None,
        persist: bool = True,
        cancel_event: Optional[threading.Event] = None,
        progress_cb: Optional[Callable[[int, str], None]] = None,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> ScanResult:
        """Validate target scope, execute selected modules, score findings, and save."""
        profile_val = profile.value if isinstance(profile, ScanProfile) else str(profile)

        def _log(msg: str) -> None:
            if log_cb:
                log_cb(msg)

        def _progress(pct: int, stage: str) -> None:
            if progress_cb:
                progress_cb(max(0, min(100, pct)), stage)

        t_start = time.perf_counter()
        _progress(2, "Validating target and scope...")
        _log(f"[CORE] Validating target '{raw_target}' for profile '{profile_val}'...")

        validation = validate_target(raw_target, self.config, resolve_dns=True)
        if not validation.valid:
            log_authorization(raw_target, profile_val, authorized_by, f"BLOCKED: {validation.error_message}", approved=False)
            if self.db:
                self.db.add_audit_log("SCAN_BLOCKED", raw_target, authorized_by, validation.error_message)
            raise ValueError(validation.error_message)

        log_authorization(
            validation.normalized_target,
            profile_val,
            authorized_by or self.config.analyst_name,
            scope_note or "Authorized scan confirmed via CYBERSCOPE",
            approved=True,
        )
        if self.db:
            self.db.add_audit_log(
                "SCAN_AUTHORIZED",
                validation.normalized_target,
                authorized_by or self.config.analyst_name,
                f"Profile={profile_val}; Note={scope_note}",
            )

        for w in validation.warnings:
            _log(f"[SCOPE] {w}")

        result = ScanResult(
            target_input=raw_target,
            normalized_target=validation.normalized_target,
            target_type=validation.target_type,
            hostname=validation.hostname,
            resolved_ips=list(validation.resolved_ips),
            profile=profile_val,
            authorized_by=authorized_by or self.config.analyst_name,
            scope_note=scope_note or "Explicitly authorized assessment",
            audit_events=[
                f"Authorized by {authorized_by or self.config.analyst_name} at {utc_now_iso()}",
                f"Target normalized: {validation.normalized_target} ({validation.target_type})",
            ]
            + validation.warnings,
            limitations=[
                "Checks are strictly non-destructive and passive/read-only; no exploit payloads, brute force, or authentication bypasses were attempted.",
                "Banner-based software version findings represent potential indicators unless verified against vendor patch backports.",
                "Results reflect target posture at the time of scanning and are limited to the approved scope.",
            ],
        )

        all_findings: List[Finding] = []
        is_full = profile_val == ScanProfile.FULL.value
        run_web = is_full or profile_val in (ScanProfile.WEBSITE.value, ScanProfile.VULNERABILITY.value)
        run_dns = is_full or profile_val in (ScanProfile.WEBSITE.value, ScanProfile.IP.value, ScanProfile.RECON.value)
        run_ssl = is_full or profile_val in (ScanProfile.WEBSITE.value, ScanProfile.VULNERABILITY.value)
        run_ip = is_full or profile_val in (ScanProfile.IP.value, ScanProfile.NETWORK.value, ScanProfile.RECON.value)
        run_ports = is_full or profile_val in (ScanProfile.NETWORK.value, ScanProfile.IP.value)
        run_vuln = is_full or profile_val == ScanProfile.VULNERABILITY.value
        run_recon = is_full or profile_val == ScanProfile.RECON.value

        def _cancelled() -> bool:
            if cancel_event and cancel_event.is_set():
                result.status = "cancelled"
                _log("[CORE] Scan cancelled by operator.")
                return True
            return False

        # 1. DNS Analysis
        if run_dns and not _cancelled():
            _progress(12, "Analyzing DNS records...")
            try:
                dns_data, dns_findings = analyze_dns(
                    validation.hostname,
                    timeout=self.config.request_timeout_sec,
                    log_cb=_log,
                )
                result.dns_info = dns_data
                all_findings.extend(dns_findings)
                if not result.resolved_ips:
                    result.resolved_ips = dns_data.get("records", {}).get("A", []) + dns_data.get("records", {}).get("AAAA", [])
            except Exception as exc:
                err = f"DNS module error: {exc}"
                result.errors.append(err)
                _log(f"[ERROR] {err}")

        # 2. Website Analysis
        if run_web and not _cancelled():
            _progress(28, "Analyzing website & HTTP security headers...")
            try:
                web_data, web_findings = analyze_website(
                    validation.normalized_target,
                    target_type=validation.target_type,
                    timeout=self.config.request_timeout_sec,
                    rate_limit_delay=self.config.rate_limit_delay_sec,
                    user_agent=self.config.user_agent,
                    verify_ssl=self.config.verify_ssl_for_http,
                    log_cb=_log,
                )
                result.website = web_data
                all_findings.extend(web_findings)
            except Exception as exc:
                err = f"Website module error: {exc}"
                result.errors.append(err)
                _log(f"[ERROR] {err}")

        # 3. SSL/TLS Analysis
        if run_ssl and not _cancelled():
            tls_port = validation.port if (validation.scheme == "https" and validation.port) else 443
            _progress(45, f"Inspecting SSL/TLS on port {tls_port}...")
            try:
                ssl_data, ssl_findings = analyze_ssl(
                    validation.hostname,
                    port=tls_port,
                    timeout=self.config.request_timeout_sec,
                    log_cb=_log,
                )
                result.ssl_info = ssl_data
                all_findings.extend(ssl_findings)
            except Exception as exc:
                err = f"SSL/TLS module error: {exc}"
                result.errors.append(err)
                _log(f"[ERROR] {err}")

        # 4. IP & WHOIS / Geolocation Analysis
        if run_ip and not _cancelled():
            _progress(58, "Analyzing IP metadata, WHOIS & connectivity...")
            try:
                ip_data, ip_findings = analyze_ip(
                    validation.hostname,
                    result.resolved_ips,
                    geolocation_enabled=self.config.geolocation_enabled,
                    timeout=self.config.geolocation_timeout_sec,
                    log_cb=_log,
                )
                result.ip_info = ip_data
                all_findings.extend(ip_findings)
                if ip_data.get("resolved_ips"):
                    result.resolved_ips = list(ip_data["resolved_ips"])
            except Exception as exc:
                err = f"IP module error: {exc}"
                result.errors.append(err)
                _log(f"[ERROR] {err}")

        # 5. Safe TCP Port / Nmap Service Analysis
        if run_ports and not _cancelled():
            target_ip = result.resolved_ips[0] if result.resolved_ips else ""
            if target_ip:
                _progress(72, f"Running safe TCP port checks on {target_ip}...")
                try:
                    ports_to_scan = port_spec or (
                        f"{validation.port},{self.config.default_ports}"
                        if validation.port
                        else self.config.default_ports
                    )
                    port_data, port_findings = scan_ports(
                        target_ip,
                        port_spec=ports_to_scan,
                        timeout=min(self.config.request_timeout_sec, 3.0),
                        rate_limit_delay=min(self.config.rate_limit_delay_sec, 0.2),
                        max_workers=self.config.max_port_workers,
                        enable_nmap=self.config.enable_nmap_if_available,
                        cancel_event=cancel_event,
                        log_cb=_log,
                    )
                    result.ports = port_data
                    all_findings.extend(port_findings)
                except Exception as exc:
                    err = f"Port scanner error: {exc}"
                    result.errors.append(err)
                    _log(f"[ERROR] {err}")
            else:
                _log("[PORTS] Skipped: no resolved IP available for target.")
                result.limitations.append("Port scan skipped because target hostname could not be resolved to an IP.")

        # 6. Vulnerability & Misconfiguration Assessment
        if run_vuln and not _cancelled():
            _progress(84, "Running non-destructive vulnerability & OWASP checks...")
            try:
                base_url = result.website.get("final_url") or (
                    validation.normalized_target if validation.target_type == "url" else ""
                )
                vuln_data, vuln_findings = run_vulnerability_checks(
                    base_url=base_url,
                    website_data=result.website,
                    ssl_data=result.ssl_info,
                    timeout=self.config.request_timeout_sec,
                    rate_limit_delay=self.config.rate_limit_delay_sec,
                    user_agent=self.config.user_agent,
                    verify_ssl=self.config.verify_ssl_for_http,
                    log_cb=_log,
                )
                result.vulnerabilities = vuln_data
                all_findings.extend(vuln_findings)
            except Exception as exc:
                err = f"Vulnerability checker error: {exc}"
                result.errors.append(err)
                _log(f"[ERROR] {err}")

        # 7. Passive Reconnaissance & Asset Inventory
        if run_recon and not _cancelled():
            _progress(92, "Collecting passive reconnaissance & asset inventory...")
            try:
                recon_data, recon_findings = run_reconnaissance(
                    hostname=validation.hostname,
                    dns_info=result.dns_info,
                    website_info=result.website,
                    ip_info=result.ip_info,
                    enable_external_osint=self.config.enable_external_osint,
                    timeout=max(6.0, self.config.request_timeout_sec),
                    log_cb=_log,
                )
                result.recon = recon_data
                all_findings.extend(recon_findings)
            except Exception as exc:
                err = f"Reconnaissance module error: {exc}"
                result.errors.append(err)
                _log(f"[ERROR] {err}")

        # 8. Deduplicate findings & calculate Risk Score (0-100)
        result.findings = deduplicate_findings(all_findings)
        result.score_breakdown = calculate_security_score(result.findings)
        result.completed_at = utc_now_iso()
        result.duration_sec = round(time.perf_counter() - t_start, 2)

        if result.status != "cancelled":
            result.status = "partial" if result.errors else "completed"

        if persist and self.db:
            try:
                self.db.save_scan(result)
                self.db.add_audit_log(
                    "SCAN_COMPLETED",
                    result.normalized_target,
                    result.authorized_by,
                    f"id={result.db_id} score={result.score_breakdown.score} findings={len(result.findings)} status={result.status}",
                )
            except Exception as exc:
                _log(f"[DB] Failed to save scan history: {exc}")

        _progress(100, f"Assessment complete — Score {result.score_breakdown.score}/100 ({result.score_breakdown.grade})")
        _log(
            f"[DONE] {result.normalized_target} | Score={result.score_breakdown.score}/100 "
            f"({result.score_breakdown.grade}) | Findings={len(result.findings)} | Duration={result.duration_sec:.2f}s"
        )
        return result
