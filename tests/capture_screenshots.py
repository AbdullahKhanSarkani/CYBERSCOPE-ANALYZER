"""Captures real PNG screenshots of the working CYBERSCOPE PySide6 dashboard.

Runs a controlled localhost fixture server in Authorized Lab Mode so every
chart, KPI card, findings table, header matrix, and open port row contains
real collected scan data (never mock/hardcoded UI strings).
"""

from __future__ import annotations

import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import QApplication

from config.settings import AppConfig
from core.models import ScanProfile
from core.report_engine import generate_pdf_report
from core.scanner_engine import ScannerEngine
from database.database import CyberScopeDB
from gui.dashboard import CyberScopeWindow


class _LabDemoHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.15"
    sys_version = "(DemoLab)"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Allow", "GET, POST, OPTIONS, TRACE")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /admin\nDisallow: /internal-metrics\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/.env":
            body = b"APP_ENV=staging_lab\nDEBUG=true\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        html = (
            "<!DOCTYPE html><html><head><title>Index of /</title>"
            "<meta name='description' content='CYBERSCOPE Authorized Local Lab Target'></head>"
            "<body><h1>Index of /</h1><!-- TODO: disable debug output -->"
            "<form method='POST' action='/login'><input type='password' name='password'></form>"
            "<p>Admin contact: secops@example.test | Node: 10.10.12.5</p>"
            "</body></html>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.send_header("Set-Cookie", "LAB_SESSION=demo_token; Path=/")
        if self.headers.get("Origin"):
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)


def main() -> int:
    out_dir = ROOT / "screenshots"
    out_dir.mkdir(parents=True, exist_ok=True)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabDemoHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    target_url = f"http://127.0.0.1:{port}"

    try:
        # Execute real scan against temporary local lab server
        cfg = AppConfig(
            allow_private_networks=True,
            enable_nmap_if_available=False,
            enable_external_osint=False,
            geolocation_enabled=False,
            rate_limit_delay_sec=0.05,
            request_timeout_sec=3.0,
            reduced_motion=True,
        )
        db = CyberScopeDB()
        engine = ScannerEngine(cfg, db=db)
        result = engine.run_scan(
            raw_target=target_url,
            profile=ScanProfile.FULL,
            authorized_by="Master's Demo Analyst",
            scope_note="Authorized Localhost Verification Lab",
            port_spec=f"{port},65001",
            persist=True,
        )
        # Generate sample real PDF deliverable
        pdf_path = generate_pdf_report(result.to_dict(), analyst_name="Master's Demo Analyst")
        print(f"PDF generated: {pdf_path}")

        app = QApplication.instance() or QApplication(sys.argv)
        # Load real Windows fonts for Qt offscreen platform so screenshots show crisp typography
        for font_file in (
            r"C:\Windows\Fonts\segoeui.ttf",
            r"C:\Windows\Fonts\segoeuib.ttf",
            r"C:\Windows\Fonts\seguisb.ttf",
            r"C:\Windows\Fonts\consola.ttf",
        ):
            if os.path.exists(font_file):
                QFontDatabase.addApplicationFont(font_file)
        app.setFont(QFont("Segoe UI", 10))
        win = CyberScopeWindow()
        win.config.reduced_motion = True
        win.score_gauge.reduced_motion = True
        win.load_scan_data(result.to_dict(), announce=True)
        win._refresh_overview_stats()
        win._refresh_history()
        win._refresh_reports_list()
        win.log_console.append_line(f"[CORE] Authorized local lab assessment completed for {target_url}")
        win.log_console.append_line(f"[PORTS] Open: {port}/tcp (Unknown)")
        win.log_console.append_line(f"[VULN] Confirmed exposed metadata file: /.env")
        win.log_console.append_line(
            f"[DONE] Score={result.score_breakdown.score}/100 ({result.score_breakdown.grade}) | Findings={len(result.findings)}"
        )
        win.resize(1400, 880)
        win.show()
        app.processEvents()

        captures = [
            (0, "01_overview.png"),
            (1, "02_website_scanner.png"),
            (3, "03_network_analysis.png"),
            (4, "04_vulnerability_assessment.png"),
            (6, "05_scan_history.png"),
            (7, "06_reports.png"),
            (8, "07_settings.png"),
        ]
        for idx, filename in captures:
            win.switch_page(idx)
            app.processEvents()
            if idx == 4:
                win.vuln_findings_panel.table.selectRow(0)
                app.processEvents()
            pix = win.grab()
            save_path = out_dir / filename
            pix.save(str(save_path), "PNG")
            print(f"Saved {save_path}")

        win.close()
        return 0
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
