"""Tests for CYBERSCOPE risk scoring engine (0-100, confirmed vs indicator)."""

from core.models import Confidence, Finding, Severity
from core.risk_engine import calculate_security_score


def test_clean_score_is_100():
    sb = calculate_security_score([])
    assert sb.score == 100
    assert sb.grade == "A"
    assert sb.confirmed_count == 0
    assert sb.indicator_count == 0


def test_confirmed_vs_indicator_weights():
    f_conf = Finding(
        title="Missing HSTS",
        severity=Severity.MEDIUM,
        confidence=Confidence.CONFIRMED,
        category="Headers",
        module="website_analyzer",
        description="desc",
        evidence="ev",
        remediation="rem",
        affected_asset="https://example.com",
    )
    f_ind = Finding(
        title="Older Apache Banner",
        severity=Severity.MEDIUM,
        confidence=Confidence.INDICATOR,
        category="Components",
        module="vulnerability_checker",
        description="desc",
        evidence="ev",
        remediation="rem",
        affected_asset="https://example.com",
    )
    sb_conf = calculate_security_score([f_conf])
    sb_ind = calculate_security_score([f_ind])
    assert sb_conf.score == 93  # 100 - 7
    assert sb_ind.score == 96 or sb_ind.score == 97  # 100 - 3.5 -> round(96.5)=96
    assert sb_conf.score < sb_ind.score


def test_deduplication_and_tier_caps():
    # Six identical High findings should deduplicate to one
    dups = [
        Finding(
            title="Duplicate Issue",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            category="Cat",
            module="m",
            description="d",
            evidence="e",
            remediation="r",
            affected_asset="target",
        )
        for _ in range(6)
    ]
    sb = calculate_security_score(dups)
    assert sb.score == 86  # Only 14 deducted once
    assert sb.confirmed_count == 1
