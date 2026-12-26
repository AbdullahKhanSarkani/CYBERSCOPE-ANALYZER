"""CYBERSCOPE desktop application and CLI entrypoint.

Usage:
    python main.py                                 # Launch PySide6 Desktop GUI
    python main.py --api                           # Launch optional FastAPI local server (127.0.0.1)
    python main.py --scan example.com --authorized # Run authorized CLI scan and print JSON summary
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Ensure project root is importable regardless of working directory
ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from config.settings import load_config
from core.models import ScanProfile
from core.report_engine import generate_pdf_report
from core.scanner_engine import ScannerEngine
from database.database import CyberScopeDB


def launch_gui() -> int:
    from PySide6.QtWidgets import QApplication

    from gui.dashboard import CyberScopeWindow

    app = QApplication(sys.argv)
    app.setApplicationName("CYBERSCOPE")
    app.setOrganizationName("CyberScope Research Lab")
    window = CyberScopeWindow()
    window.show()
    return app.exec()


def launch_api() -> int:
    import uvicorn

    cfg = load_config()
    print(f"Starting CYBERSCOPE local API on http://127.0.0.1:{cfg.api_port}")
    uvicorn.run("api.local_api:app", host="127.0.0.1", port=cfg.api_port, reload=False)
    return 0


def run_cli_scan(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("ERROR: Explicit authorization flag (--authorized) is required to run a scan.", file=sys.stderr)
        return 2
    cfg = load_config()
    if args.allow_private:
        cfg.allow_private_networks = True
    db = CyberScopeDB()
    engine = ScannerEngine(cfg, db=db)
    profile = args.profile
    result = engine.run_scan(
        raw_target=args.scan,
        profile=profile,
        authorized_by=args.analyst,
        scope_note="Authorized CLI scan",
        port_spec=args.ports,
        persist=True,
        log_cb=lambda m: print(m, flush=True),
    )
    if args.pdf:
        pdf_path = generate_pdf_report(
            result.to_dict(), analyst_name=cfg.analyst_name, organization=cfg.organization_name
        )
        print(f"PDF Report saved to: {pdf_path}")
    sb = result.score_breakdown
    print(
        json.dumps(
            {
                "db_id": result.db_id,
                "target": result.normalized_target,
                "score": sb.score if sb else None,
                "grade": sb.grade if sb else None,
                "findings_count": len(result.findings),
                "duration_sec": result.duration_sec,
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CYBERSCOPE — Intelligent Website & Network Security Analyzer")
    parser.add_argument("--api", action="store_true", help="Run optional local FastAPI server (127.0.0.1)")
    parser.add_argument("--scan", type=str, help="Run authorized headless CLI scan against target")
    parser.add_argument("--profile", type=str, default=ScanProfile.FULL.value, help="Scan profile name")
    parser.add_argument("--ports", type=str, default=None, help="Optional authorized TCP port spec")
    parser.add_argument("--authorized", action="store_true", help="Confirm explicit authorization for --scan")
    parser.add_argument("--allow-private", action="store_true", help="Allow private/loopback target (authorized lab)")
    parser.add_argument("--analyst", type=str, default="CLI Analyst", help="Analyst name for audit log")
    parser.add_argument("--pdf", action="store_true", help="Generate PDF report after CLI scan")
    args = parser.parse_args()

    if args.api:
        return launch_api()
    if args.scan:
        return run_cli_scan(args)
    return launch_gui()


if __name__ == "__main__":
    raise SystemExit(main())
