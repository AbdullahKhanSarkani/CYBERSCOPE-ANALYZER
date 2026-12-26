"""Core typed data models used across all CYBERSCOPE modules."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class Severity(str, Enum):
    """Risk severity classifications aligned with industry practice."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return order[self]


class Confidence(str, Enum):
    """Distinguishes directly verified issues from heuristic indicators."""

    CONFIRMED = "Confirmed"
    INDICATOR = "Potential Indicator"


class ScanProfile(str, Enum):
    """Available authorized scan workflows."""

    FULL = "Full Security Assessment"
    WEBSITE = "Website Analyzer"
    IP = "IP Analyzer"
    NETWORK = "Network & Port Analysis"
    VULNERABILITY = "Vulnerability Assessment"
    RECON = "Passive Reconnaissance"


@dataclass
class Finding:
    """Single evidence-backed security finding or observation."""

    title: str
    severity: Severity
    category: str
    module: str
    description: str
    evidence: str
    remediation: str
    confidence: Confidence = Confidence.CONFIRMED
    owasp_category: str = ""
    cwe: str = ""
    affected_asset: str = ""
    references: List[str] = field(default_factory=list)
    finding_id: str = ""

    def __post_init__(self) -> None:
        if not self.finding_id:
            seed = f"{self.module}|{self.category}|{self.title}|{self.affected_asset}|{self.evidence[:80]}"
            self.finding_id = f"CS-{hashlib.sha1(seed.encode('utf-8')).hexdigest()[:8].upper()}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "severity": self.severity.value if isinstance(self.severity, Severity) else str(self.severity),
            "confidence": self.confidence.value if isinstance(self.confidence, Confidence) else str(self.confidence),
            "category": self.category,
            "module": self.module,
            "owasp_category": self.owasp_category,
            "cwe": self.cwe,
            "affected_asset": self.affected_asset,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "references": self.references,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        sev_raw = data.get("severity", "Informational")
        conf_raw = data.get("confidence", "Confirmed")
        try:
            sev = Severity(sev_raw)
        except ValueError:
            sev = Severity.INFO
        try:
            conf = Confidence(conf_raw)
        except ValueError:
            conf = Confidence.INDICATOR
        return cls(
            finding_id=str(data.get("finding_id", "")),
            title=str(data.get("title", "")),
            severity=sev,
            confidence=conf,
            category=str(data.get("category", "")),
            module=str(data.get("module", "")),
            owasp_category=str(data.get("owasp_category", "")),
            cwe=str(data.get("cwe", "")),
            affected_asset=str(data.get("affected_asset", "")),
            description=str(data.get("description", "")),
            evidence=str(data.get("evidence", "")),
            remediation=str(data.get("remediation", "")),
            references=list(data.get("references", []) or []),
        )


@dataclass
class ScoreBreakdown:
    """Transparent explanation of how the 0–100 security score was calculated."""

    score: int
    grade: str
    risk_level: str
    severity_counts: Dict[str, int]
    confirmed_count: int
    indicator_count: int
    deductions: List[Dict[str, Any]]
    methodology_note: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "grade": self.grade,
            "risk_level": self.risk_level,
            "severity_counts": self.severity_counts,
            "confirmed_count": self.confirmed_count,
            "indicator_count": self.indicator_count,
            "deductions": self.deductions,
            "methodology_note": self.methodology_note,
        }


@dataclass
class ScanResult:
    """Aggregated result container returned by the scanner engine."""

    target_input: str
    normalized_target: str
    target_type: str  # "url", "domain", "ipv4", "ipv6"
    hostname: str
    resolved_ips: List[str] = field(default_factory=list)
    profile: str = ScanProfile.FULL.value
    status: str = "completed"  # completed, partial, cancelled, error
    started_at: str = field(default_factory=utc_now_iso)
    completed_at: str = ""
    duration_sec: float = 0.0
    authorized_by: str = ""
    scope_note: str = ""
    db_id: Optional[int] = None

    # Module result dictionaries
    website: Dict[str, Any] = field(default_factory=dict)
    ssl_info: Dict[str, Any] = field(default_factory=dict)
    dns_info: Dict[str, Any] = field(default_factory=dict)
    ip_info: Dict[str, Any] = field(default_factory=dict)
    ports: Dict[str, Any] = field(default_factory=dict)
    recon: Dict[str, Any] = field(default_factory=dict)
    vulnerabilities: Dict[str, Any] = field(default_factory=dict)

    findings: List[Finding] = field(default_factory=list)
    score_breakdown: Optional[ScoreBreakdown] = None
    errors: List[str] = field(default_factory=list)
    audit_events: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "db_id": self.db_id,
            "target_input": self.target_input,
            "normalized_target": self.normalized_target,
            "target_type": self.target_type,
            "hostname": self.hostname,
            "resolved_ips": self.resolved_ips,
            "profile": self.profile,
            "status": self.status,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_sec": round(self.duration_sec, 2),
            "authorized_by": self.authorized_by,
            "scope_note": self.scope_note,
            "website": self.website,
            "ssl_info": self.ssl_info,
            "dns_info": self.dns_info,
            "ip_info": self.ip_info,
            "ports": self.ports,
            "recon": self.recon,
            "vulnerabilities": self.vulnerabilities,
            "findings": [f.to_dict() for f in self.findings],
            "score_breakdown": self.score_breakdown.to_dict() if self.score_breakdown else None,
            "errors": self.errors,
            "audit_events": self.audit_events,
            "limitations": self.limitations,
        }
