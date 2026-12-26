"""Automated, transparent security risk scoring engine (0–100).

Deduction model:
- Starts from a baseline score of 100.
- Confirmed findings apply full severity weight; Potential Indicators apply 50% weight.
- Category caps prevent a single noisy category (e.g., many Informational headers)
  from unfairly collapsing the entire score.
- Returns a complete deduction ledger explaining every point removed.
"""

from __future__ import annotations

from typing import Any, Dict, List

from core.models import Confidence, Finding, ScoreBreakdown, Severity

# Per-finding base deductions
SEVERITY_WEIGHTS: Dict[Severity, float] = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 14.0,
    Severity.MEDIUM: 7.0,
    Severity.LOW: 3.0,
    Severity.INFO: 0.0,
}

# Maximum total deduction permitted from a single severity tier to keep scoring balanced
TIER_CAPS: Dict[Severity, float] = {
    Severity.CRITICAL: 60.0,
    Severity.HIGH: 42.0,
    Severity.MEDIUM: 28.0,
    Severity.LOW: 12.0,
    Severity.INFO: 0.0,
}

CONFIDENCE_MULTIPLIER: Dict[Confidence, float] = {
    Confidence.CONFIRMED: 1.0,
    Confidence.INDICATOR: 0.5,
}


def deduplicate_findings(findings: List[Finding]) -> List[Finding]:
    """Deduplicate identical findings while keeping the highest confidence version."""
    by_key: Dict[str, Finding] = {}
    for item in findings:
        key = f"{item.title.lower().strip()}|{item.affected_asset.lower().strip()}"
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = item
        else:
            # Prefer higher severity or Confirmed confidence
            if (item.severity.rank > existing.severity.rank) or (
                item.severity == existing.severity
                and item.confidence == Confidence.CONFIRMED
                and existing.confidence != Confidence.CONFIRMED
            ):
                by_key[key] = item
    return sorted(
        by_key.values(),
        key=lambda f: (
            -f.severity.rank,
            0 if f.confidence == Confidence.CONFIRMED else 1,
            f.title.lower(),
        ),
    )


def score_to_grade(score: int) -> tuple[str, str]:
    """Convert numerical 0–100 security score into letter grade and risk posture label."""
    if score >= 90:
        return "A", "Minimal Risk"
    if score >= 80:
        return "B", "Low Risk"
    if score >= 65:
        return "C", "Moderate Risk"
    if score >= 50:
        return "D", "Elevated Risk"
    return "F", "High / Critical Risk"


def calculate_security_score(findings: List[Finding]) -> ScoreBreakdown:
    """Compute a transparent 0–100 security posture score from a list of findings."""
    unique_findings = deduplicate_findings(findings)

    severity_counts: Dict[str, int] = {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
        Severity.INFO.value: 0,
    }
    confirmed_count = 0
    indicator_count = 0

    tier_totals: Dict[Severity, float] = {sev: 0.0 for sev in Severity}
    deductions: List[Dict[str, Any]] = []

    for f in unique_findings:
        sev = f.severity if isinstance(f.severity, Severity) else Severity.INFO
        conf = f.confidence if isinstance(f.confidence, Confidence) else Confidence.INDICATOR

        severity_counts[sev.value] = severity_counts.get(sev.value, 0) + 1
        if conf == Confidence.CONFIRMED:
            confirmed_count += 1
        else:
            indicator_count += 1

        base = SEVERITY_WEIGHTS.get(sev, 0.0)
        mult = CONFIDENCE_MULTIPLIER.get(conf, 0.5)
        raw_deduction = round(base * mult, 2)

        if raw_deduction <= 0:
            continue

        remaining_cap = max(0.0, TIER_CAPS[sev] - tier_totals[sev])
        applied = round(min(raw_deduction, remaining_cap), 2)
        tier_totals[sev] += applied

        deductions.append(
            {
                "finding_id": f.finding_id,
                "title": f.title,
                "severity": sev.value,
                "confidence": conf.value,
                "base_weight": base,
                "confidence_multiplier": mult,
                "applied_deduction": applied,
                "capped": applied < raw_deduction,
            }
        )

    total_deduction = sum(tier_totals.values())
    score = max(0, min(100, int(round(100.0 - total_deduction))))
    grade, risk_level = score_to_grade(score)

    methodology_note = (
        "Score starts at 100. Weights: Critical=25 (cap 60), High=14 (cap 42), "
        "Medium=7 (cap 28), Low=3 (cap 12), Informational=0. "
        "Confirmed findings apply 100% weight; Potential Indicators apply 50% weight."
    )

    return ScoreBreakdown(
        score=score,
        grade=grade,
        risk_level=risk_level,
        severity_counts=severity_counts,
        confirmed_count=confirmed_count,
        indicator_count=indicator_count,
        deductions=deductions,
        methodology_note=methodology_note,
    )
