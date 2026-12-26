"""Tests for target normalization, private IP blocking, and scope allowlists."""

from config.settings import AppConfig
from core.target_validation import parse_port_spec, validate_target


def test_blocks_private_and_loopback_by_default():
    cfg = AppConfig(allow_private_networks=False)
    for target in ("127.0.0.1", "localhost", "192.168.1.10", "10.0.0.5", "http://127.0.0.1:8000"):
        res = validate_target(target, cfg, resolve_dns=False)
        assert not res.valid, f"Expected {target} to be blocked"
        assert res.is_private_or_local


def test_allows_localhost_in_authorized_lab_mode():
    cfg = AppConfig(allow_private_networks=True)
    res = validate_target("http://127.0.0.1:8080/app", cfg, resolve_dns=False)
    assert res.valid
    assert res.target_type == "url"
    assert res.hostname == "127.0.0.1"
    assert res.port == 8080
    assert res.normalized_target == "http://127.0.0.1:8080/app"
    assert any("Authorized Lab Mode" in w for w in res.warnings)


def test_rejects_invalid_schemes_and_injection():
    cfg = AppConfig(allow_private_networks=True)
    for bad in ("", "file:///etc/passwd", "javascript:alert(1)", "example.com\nrm", "http://a b.com"):
        res = validate_target(bad, cfg, resolve_dns=False)
        assert not res.valid


def test_scope_allowlist_wildcard_and_cidr():
    cfg = AppConfig(
        allow_private_networks=True,
        enforce_scope_allowlist=True,
        scope_allowlist=["*.example.com", "127.0.0.0/24"],
    )
    assert validate_target("app.example.com", cfg, resolve_dns=False).valid
    assert validate_target("example.com", cfg, resolve_dns=False).valid
    assert validate_target("127.0.0.1", cfg, resolve_dns=False).valid
    assert not validate_target("other.org", cfg, resolve_dns=False).valid
    assert not validate_target("10.0.0.5", cfg, resolve_dns=False).valid


def test_parse_port_spec_caps_and_cleans():
    ports, warnings = parse_port_spec("80,443,8000-8002,invalid,99999", max_ports=10)
    assert ports == [80, 443, 8000, 8001, 8002]
    assert len(warnings) >= 2

    capped, cap_warn = parse_port_spec("1-200", max_ports=16)
    assert len(capped) == 16
    assert cap_warn
