"""Integration tests against a real temporary localhost HTTP test server.

Verifies website_analyzer, port_scanner, vulnerability_checker, ScannerEngine,
SQLite persistence, and ReportLab PDF/JSON/CSV/HTML report exports end-to-end.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from config.settings import AppConfig
from core.models import ScanProfile
from core.report_engine import (
    export_csv_findings,
    export_json_report,
    export_plotly_html_summary,
    generate_pdf_report,
)
from core.scanner_engine import ScannerEngine
from database.database import CyberScopeDB


class _VulnerableLabHandler(BaseHTTPRequestHandler):
    """Intentionally misconfigured LOCAL TEST fixture mimicking common posture issues."""

    server_version = "Apache/2.2.15"
    sys_version = "(LabTest)"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return  # Keep test output quiet

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Allow", "GET, POST, OPTIONS, TRACE")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        origin = self.headers.get("Origin")
        if self.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /admin-lab\nDisallow: /backup\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/.env":
            body = b"APP_ENV=lab_test\nDEBUG=true\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        html = (
            "<!DOCTYPE html><html><head><title>Index of /</title>"
            "<meta name='generator' content='LabCMS 1.0'></head>"
            "<body><h1>Index of /</h1><!-- TODO: remove internal debug endpoint -->"
            "<form method='POST' action='/login'><input type='password' name='pw'></form>"
            "<p>Contact: lab@example.test | Internal node: 10.20.30.40</p>"
            "</body></html>"
        ).encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.send_header("Set-Cookie", "SESSIONID=labdummy123; Path=/")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)


@pytest.fixture()
def lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _VulnerableLabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}", port
    server.shutdown()
    server.server_close()


def test_full_end_to_end_localhost_scan_and_reports(lab_server, tmp_path: Path):
    base_url, port = lab_server
    cfg = AppConfig(
        allow_private_networks=True,
        enable_nmap_if_available=False,
        enable_external_osint=False,
        geolocation_enabled=False,
        rate_limit_delay_sec=0.05,
        request_timeout_sec=3.0,
    )
    db = CyberScopeDB(db_path=tmp_path / "test_cyberscope.db")
    engine = ScannerEngine(cfg, db=db)

    result = engine.run_scan(
        raw_target=base_url,
        profile=ScanProfile.FULL,
        authorized_by="pytest-suite",
        scope_note="Local unit test fixture",
        port_spec=f"{port},65001",
        persist=True,
    )

    assert result.db_id is not None
    assert result.status == "completed"
    assert result.website["reachable"] is True
    assert result.website["robots_txt"]["exists"] is True
    assert len(result.website["cookies"]) == 1
    assert any(p["port"] == port for p in result.ports["open_ports"])

    titles = {f.title for f in result.findings}
    assert any("Unencrypted HTTP" in t for t in titles)
    assert any("Password Form Submitted Over Unencrypted HTTP" in t for t in titles)
    assert any("Environment Configuration File (.env)" in t for t in titles)
    assert any("Directory Listing" in t for t in titles)
    assert any("CORS Reflects Arbitrary Origin" in t for t in titles)
    assert any("Server Software Version Disclosure" in t for t in titles)
    assert any("Potentially Outdated Software Indicator" in t for t in titles)
    assert any("Cookie 'SESSIONID'" in t for t in titles)
    assert result.score_breakdown is not None
    assert result.score_breakdown.score < 50  # Seriously misconfigured fixture

    # Verify DB reload & stats
    reloaded = db.get_scan(result.db_id)
    assert reloaded is not None
    assert reloaded["normalized_target"] == base_url
    stats = db.get_stats()
    assert stats["total_scans"] == 1
    assert len(db.list_audit_logs()) >= 2

    # Verify report exports
    pdf_path = generate_pdf_report(reloaded, output_path=tmp_path / "report.pdf")
    json_path = export_json_report(reloaded, output_path=tmp_path / "report.json")
    csv_path = export_csv_findings(reloaded, output_path=tmp_path / "findings.csv")
    html_path = export_plotly_html_summary(reloaded, output_path=tmp_path / "analytics.html")

    for p in (pdf_path, json_path, csv_path, html_path):
        assert p.exists() and p.stat().st_size > 200
    assert pdf_path.read_bytes().startswith(b"%PDF")
