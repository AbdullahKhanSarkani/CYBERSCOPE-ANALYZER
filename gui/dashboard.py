"""CYBERSCOPE Main Desktop Dashboard (PySide6).

Implements 9 integrated views with a persistent navigation sidebar and top command bar:
1. Overview
2. Website Scanner
3. IP Scanner
4. Network Analysis
5. Vulnerability Assessment
6. Reconnaissance
7. Scan History (with Audit Logs tab)
8. Reports (PDF, Plotly HTML, JSON, CSV)
9. Settings (Scope, Lab Mode, Rate Limits, UI Motion, Local API)
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from PySide6.QtCore import QObject, Qt, QThread, QUrl, Signal
from PySide6.QtGui import QBrush, QColor, QDesktopServices, QFont, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from config.settings import AppConfig, REPORTS_DIR, load_config, save_config
from core.models import ScanProfile
from core.report_engine import (
    export_csv_findings,
    export_json_report,
    export_plotly_html_summary,
    generate_pdf_report,
)
from core.scanner_engine import ScannerEngine
from core.target_validation import validate_target
from database.database import CyberScopeDB
from gui.components import (
    AuthorizationDialog,
    BrandLogoWidget,
    DarkChartCanvas,
    FindingsPanel,
    LogConsole,
    MetricCard,
    SecurityScoreGauge,
)
from gui.themes import PALETTE, SEVERITY_COLORS, build_stylesheet
from modules.port_scanner import find_nmap_binary


class ScanWorker(QObject):
    """Runs ScannerEngine off the GUI thread with live progress & log signals."""

    progress = Signal(int, str)
    log = Signal(str)
    finished = Signal(dict)
    failed = Signal(str)

    def __init__(
        self,
        config: AppConfig,
        db: CyberScopeDB,
        raw_target: str,
        profile: str,
        authorized_by: str,
        scope_note: str,
        port_spec: Optional[str],
        cancel_event: threading.Event,
    ) -> None:
        super().__init__()
        self.config = config
        self.db = db
        self.raw_target = raw_target
        self.profile = profile
        self.authorized_by = authorized_by
        self.scope_note = scope_note
        self.port_spec = port_spec
        self.cancel_event = cancel_event

    def run(self) -> None:
        try:
            engine = ScannerEngine(self.config, db=self.db)
            result = engine.run_scan(
                raw_target=self.raw_target,
                profile=self.profile,
                authorized_by=self.authorized_by,
                scope_note=self.scope_note,
                port_spec=self.port_spec,
                persist=True,
                cancel_event=self.cancel_event,
                progress_cb=lambda pct, stage: self.progress.emit(pct, stage),
                log_cb=lambda msg: self.log.emit(msg),
            )
            self.finished.emit(result.to_dict())
        except Exception as exc:
            self.failed.emit(str(exc))


def _make_kv_table(headers: List[str]) -> QTableWidget:
    tbl = QTableWidget(0, len(headers))
    tbl.setHorizontalHeaderLabels(headers)
    tbl.setAlternatingRowColors(True)
    tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    tbl.verticalHeader().setVisible(False)
    hdr = tbl.horizontalHeader()
    for i in range(len(headers)):
        mode = QHeaderView.ResizeMode.Stretch if i == len(headers) - 1 else QHeaderView.ResizeMode.ResizeToContents
        hdr.setSectionResizeMode(i, mode)
    return tbl


def _fill_kv_rows(tbl: QTableWidget, rows: List[tuple[str, str]]) -> None:
    tbl.setRowCount(len(rows))
    for i, (k, v) in enumerate(rows):
        ki = QTableWidgetItem(k)
        ki.setForeground(QBrush(QColor(PALETTE["text_secondary"])))
        bf = QFont()
        bf.setBold(True)
        ki.setFont(bf)
        tbl.setItem(i, 0, ki)
        tbl.setItem(i, 1, QTableWidgetItem(str(v)))


def _scroll_wrap(widget: QWidget) -> QScrollArea:
    widget.setProperty("scrollPage", True)
    sa = QScrollArea()
    sa.setWidgetResizable(True)
    sa.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
    sa.setStyleSheet(f"QScrollArea {{ background-color: {PALETTE['bg_app']}; border: none; }}")
    sa.viewport().setStyleSheet(f"background-color: {PALETTE['bg_app']};")
    sa.setWidget(widget)
    return sa


def _page_header(title: str, subtitle: str) -> QWidget:
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 4)
    lay.setSpacing(2)
    t = QLabel(title)
    t.setProperty("role", "pageTitle")
    s = QLabel(subtitle)
    s.setProperty("role", "pageSubtitle")
    lay.addWidget(t)
    lay.addWidget(s)
    return w


class CyberScopeWindow(QMainWindow):
    """Main CYBERSCOPE desktop application window."""

    NAV_ITEMS = [
        ("Overview", "1"),
        ("Website Scanner", "2"),
        ("IP Scanner", "3"),
        ("Network Analysis", "4"),
        ("Vulnerability Assess.", "5"),
        ("Reconnaissance", "6"),
        ("Scan History", "7"),
        ("Reports", "8"),
        ("Settings", "9"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.config: AppConfig = load_config()
        self.db = CyberScopeDB()
        self.current_scan: Optional[Dict[str, Any]] = None
        self._scan_thread: Optional[QThread] = None
        self._scan_worker: Optional[ScanWorker] = None
        self._cancel_event: Optional[threading.Event] = None
        self._api_proc: Optional[subprocess.Popen[Any]] = None

        self.setWindowTitle("CYBERSCOPE — Intelligent Website & Network Security Analyzer")
        self.resize(1380, 860)
        self.setMinimumSize(1080, 680)

        self._build_shell()
        self.setStyleSheet(build_stylesheet())
        self._setup_shortcuts()
        self._refresh_scope_badge()
        self._refresh_history()
        self._refresh_overview_stats()
        self._refresh_reports_list()

        # Load latest saved scan automatically if one exists
        recent = self.db.list_scans(limit=1)
        if recent:
            loaded = self.db.get_scan(recent[0]["id"])
            if loaded:
                self.load_scan_data(loaded, announce=False)

    # ------------------------------------------------------------------ SHELL
    def _build_shell(self) -> None:
        root = QWidget()
        root.setObjectName("AppRoot")
        self.setCentralWidget(root)
        main_h = QHBoxLayout(root)
        main_h.setContentsMargins(0, 0, 0, 0)
        main_h.setSpacing(0)

        # Persistent Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(226)
        sb_lay = QVBoxLayout(sidebar)
        sb_lay.setContentsMargins(12, 16, 12, 14)
        sb_lay.setSpacing(6)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        brand_row.addWidget(BrandLogoWidget(34))
        brand_txt = QVBoxLayout()
        brand_txt.setSpacing(0)
        b_name = QLabel("CYBERSCOPE")
        b_name.setStyleSheet(f"font-size: 15px; font-weight: 800; letter-spacing: 1px; color: {PALETTE['text_primary']};")
        b_sub = QLabel("SECURITY ANALYZER")
        b_sub.setStyleSheet(f"font-size: 9.5px; font-weight: 700; letter-spacing: 1.2px; color: {PALETTE['cyan']};")
        brand_txt.addWidget(b_name)
        brand_txt.addWidget(b_sub)
        brand_row.addLayout(brand_txt)
        brand_row.addStretch()
        sb_lay.addLayout(brand_row)
        sb_lay.addSpacing(14)

        nav_label = QLabel("WORKSPACE")
        nav_label.setProperty("role", "metricLabel")
        nav_label.setContentsMargins(8, 0, 0, 2)
        sb_lay.addWidget(nav_label)

        self.nav_buttons: List[QPushButton] = []
        for idx, (label, shortcut_num) in enumerate(self.NAV_ITEMS):
            btn = QPushButton(f"  {label}")
            btn.setProperty("navItem", True)
            btn.setProperty("active", idx == 0)
            btn.setToolTip(f"{label} (Ctrl+{shortcut_num})")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, i=idx: self.switch_page(i))
            self.nav_buttons.append(btn)
            sb_lay.addWidget(btn)

        sb_lay.addStretch()

        # Scope guard status pill at sidebar footer
        self.scope_card = QFrame()
        self.scope_card.setProperty("cardElevated", True)
        sc_lay = QVBoxLayout(self.scope_card)
        sc_lay.setContentsMargins(10, 9, 10, 9)
        sc_lay.setSpacing(3)
        self.lbl_scope_mode = QLabel("SCOPE GUARD")
        self.lbl_scope_mode.setStyleSheet(f"font-size: 10px; font-weight: 700; color: {PALETTE['cyan']}; letter-spacing: 0.8px;")
        self.lbl_scope_detail = QLabel("Public targets only")
        self.lbl_scope_detail.setStyleSheet(f"font-size: 11px; color: {PALETTE['text_secondary']};")
        self.lbl_scope_detail.setWordWrap(True)
        sc_lay.addWidget(self.lbl_scope_mode)
        sc_lay.addWidget(self.lbl_scope_detail)
        sb_lay.addWidget(self.scope_card)

        ver_lbl = QLabel("v1.0 • Authorized Use Only")
        ver_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ver_lbl.setStyleSheet(f"font-size: 10px; color: {PALETTE['text_muted']}; padding-top: 4px;")
        sb_lay.addWidget(ver_lbl)

        main_h.addWidget(sidebar)

        # Right side: Top Command Bar + Stacked Pages + Collapsible Console
        right_col = QVBoxLayout()
        right_col.setContentsMargins(0, 0, 0, 0)
        right_col.setSpacing(0)

        topbar = QFrame()
        topbar.setObjectName("TopBar")
        tb_lay = QVBoxLayout(topbar)
        tb_lay.setContentsMargins(18, 12, 18, 10)
        tb_lay.setSpacing(7)

        cmd_row = QHBoxLayout()
        cmd_row.setSpacing(10)

        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("Enter authorized target (e.g., https://example.com, example.com, or IP)")
        self.target_input.setMinimumHeight(36)
        self.target_input.returnPressed.connect(self.start_scan_flow)

        self.profile_combo = QComboBox()
        self.profile_combo.addItems([p.value for p in ScanProfile])
        self.profile_combo.setMinimumWidth(210)
        self.profile_combo.setMinimumHeight(36)

        self.btn_scan = QPushButton("Run Authorized Scan")
        self.btn_scan.setProperty("variant", "primary")
        self.btn_scan.setMinimumHeight(36)
        self.btn_scan.clicked.connect(self.start_scan_flow)

        self.btn_cancel = QPushButton("Cancel")
        self.btn_cancel.setProperty("variant", "danger")
        self.btn_cancel.setMinimumHeight(36)
        self.btn_cancel.setEnabled(False)
        self.btn_cancel.clicked.connect(self.cancel_scan)

        self.btn_export_pdf = QPushButton("Export PDF")
        self.btn_export_pdf.setMinimumHeight(36)
        self.btn_export_pdf.clicked.connect(self.quick_export_pdf)

        self.btn_toggle_console = QPushButton("Console")
        self.btn_toggle_console.setProperty("variant", "ghost")
        self.btn_toggle_console.setMinimumHeight(36)
        self.btn_toggle_console.clicked.connect(self._toggle_console)

        cmd_row.addWidget(self.target_input, 1)
        cmd_row.addWidget(self.profile_combo)
        cmd_row.addWidget(self.btn_scan)
        cmd_row.addWidget(self.btn_cancel)
        cmd_row.addWidget(self.btn_export_pdf)
        cmd_row.addWidget(self.btn_toggle_console)
        tb_lay.addLayout(cmd_row)

        prog_row = QHBoxLayout()
        prog_row.setSpacing(10)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.lbl_status = QLabel("Ready — Enter an explicitly authorized target to begin.")
        self.lbl_status.setStyleSheet(f"font-size: 11.5px; color: {PALETTE['text_secondary']};")
        prog_row.addWidget(self.progress_bar, 1)
        prog_row.addWidget(self.lbl_status)
        tb_lay.addLayout(prog_row)

        right_col.addWidget(topbar)

        # Central vertical splitter (pages + collapsible log console)
        self.center_splitter = QSplitter(Qt.Orientation.Vertical)
        self.pages = QStackedWidget()
        self.pages.addWidget(self._build_overview_page())        # 0
        self.pages.addWidget(self._build_website_page())         # 1
        self.pages.addWidget(self._build_ip_page())              # 2
        self.pages.addWidget(self._build_network_page())         # 3
        self.pages.addWidget(self._build_vulnerability_page())   # 4
        self.pages.addWidget(self._build_recon_page())           # 5
        self.pages.addWidget(self._build_history_page())         # 6
        self.pages.addWidget(self._build_reports_page())         # 7
        self.pages.addWidget(self._build_settings_page())        # 8

        self.log_console = LogConsole()
        self.log_console.setMaximumHeight(220)
        self.log_console.append_line("[CORE] CYBERSCOPE initialized. Safe, non-destructive defaults active.")

        self.center_splitter.addWidget(self.pages)
        self.center_splitter.addWidget(self.log_console)
        self.center_splitter.setSizes([640, 130])
        right_col.addWidget(self.center_splitter, 1)

        main_h.addLayout(right_col, 1)

    def _setup_shortcuts(self) -> None:
        for i in range(len(self.NAV_ITEMS)):
            sc = QShortcut(QKeySequence(f"Ctrl+{i + 1}"), self)
            sc.activated.connect(lambda idx=i: self.switch_page(idx))
        QShortcut(QKeySequence("Ctrl+L"), self).activated.connect(self.target_input.setFocus)

    def switch_page(self, index: int) -> None:
        self.pages.setCurrentIndex(index)
        for i, btn in enumerate(self.nav_buttons):
            active = i == index
            btn.setProperty("active", active)
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        if index == 6:
            self._refresh_history()
        elif index == 7:
            self._refresh_reports_list()

    def _toggle_console(self) -> None:
        self.log_console.setVisible(not self.log_console.isVisible())

    # ------------------------------------------------------------------ PAGE 0: OVERVIEW
    def _build_overview_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(14)

        hdr_row = QHBoxLayout()
        hdr_row.addWidget(_page_header("Security Overview", "Posture scoring, severity breakdown, and recent assessment insights."))
        hdr_row.addStretch()
        self.lbl_active_target_badge = QLabel("No active scan loaded")
        self.lbl_active_target_badge.setProperty("role", "badge")
        hdr_row.addWidget(self.lbl_active_target_badge)
        lay.addLayout(hdr_row)

        # Top row: Score Gauge + 2x2 KPI Cards
        top_grid = QHBoxLayout()
        top_grid.setSpacing(14)

        gauge_card = QFrame()
        gauge_card.setProperty("card", True)
        gauge_card.setFixedWidth(260)
        gc_lay = QVBoxLayout(gauge_card)
        gc_lay.setContentsMargins(10, 12, 10, 10)
        self.score_gauge = SecurityScoreGauge()
        self.score_gauge.reduced_motion = self.config.reduced_motion
        gc_lay.addWidget(self.score_gauge)
        self.lbl_score_note = QLabel("Run a scan or open one from History.")
        self.lbl_score_note.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_score_note.setStyleSheet(f"font-size: 11px; color: {PALETTE['text_muted']};")
        self.lbl_score_note.setWordWrap(True)
        gc_lay.addWidget(self.lbl_score_note)
        top_grid.addWidget(gauge_card)

        kpi_grid = QGridLayout()
        kpi_grid.setSpacing(12)
        self.kpi_findings = MetricCard("Total Findings", "0", "Unique observations", PALETTE["accent"])
        self.kpi_confirmed = MetricCard("Confirmed Issues", "0", "0 potential indicators", PALETTE["high"])
        self.kpi_ports = MetricCard("Open TCP Ports", "0", "From authorized scan", PALETTE["cyan"])
        self.kpi_scans = MetricCard("Saved Scans", "0", "0 unique targets", PALETTE["success"])
        kpi_grid.addWidget(self.kpi_findings, 0, 0)
        kpi_grid.addWidget(self.kpi_confirmed, 0, 1)
        kpi_grid.addWidget(self.kpi_ports, 1, 0)
        kpi_grid.addWidget(self.kpi_scans, 1, 1)
        top_grid.addLayout(kpi_grid, 1)
        lay.addLayout(top_grid)

        # Charts row
        charts_row = QHBoxLayout()
        charts_row.setSpacing(14)
        self.chart_severity = DarkChartCanvas(height=210)
        self.chart_trend = DarkChartCanvas(height=210)
        charts_row.addWidget(self.chart_severity, 1)
        charts_row.addWidget(self.chart_trend, 1)
        lay.addLayout(charts_row)

        # Latest findings preview
        sec_hdr = QHBoxLayout()
        t_lbl = QLabel("HIGHEST-PRIORITY FINDINGS")
        t_lbl.setProperty("role", "metricLabel")
        btn_all = QPushButton("Open Full Assessment →")
        btn_all.setProperty("variant", "ghost")
        btn_all.clicked.connect(lambda: self.switch_page(4))
        sec_hdr.addWidget(t_lbl)
        sec_hdr.addStretch()
        sec_hdr.addWidget(btn_all)
        lay.addLayout(sec_hdr)

        self.overview_findings = FindingsPanel(compact=True)
        lay.addWidget(self.overview_findings)
        return _scroll_wrap(page)

    # ------------------------------------------------------------------ PAGE 1: WEBSITE SCANNER
    def _build_website_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(12)
        lay.addWidget(_page_header("Website Analyzer", "HTTP/HTTPS response posture, security headers, TLS certificate, cookies, and discovered technologies."))

        cards_row = QHBoxLayout()
        cards_row.setSpacing(12)
        self.web_status_card = MetricCard("HTTP Status", "—", "Not scanned", PALETTE["cyan"])
        self.web_latency_card = MetricCard("Response Time", "—", "Milliseconds", PALETTE["accent"])
        self.web_tls_card = MetricCard("TLS Protocol", "—", "Certificate status", PALETTE["success"])
        self.web_tech_card = MetricCard("Tech Markers", "0", "Passive fingerprints", PALETTE["medium"])
        for c in (self.web_status_card, self.web_latency_card, self.web_tls_card, self.web_tech_card):
            cards_row.addWidget(c, 1)
        lay.addLayout(cards_row)

        tabs = QTabWidget()
        # Headers Tab
        t_hdr = QWidget()
        th_l = QVBoxLayout(t_hdr)
        self.web_headers_tbl = _make_kv_table(["Security Header", "Status / Value"])
        th_l.addWidget(self.web_headers_tbl)
        tabs.addTab(t_hdr, "Security Headers")

        # SSL/TLS Tab
        t_ssl = QWidget()
        ts_l = QVBoxLayout(t_ssl)
        self.web_ssl_tbl = _make_kv_table(["TLS Property", "Value"])
        ts_l.addWidget(self.web_ssl_tbl)
        tabs.addTab(t_ssl, "SSL / TLS Certificate")

        # Cookies Tab
        t_cook = QWidget()
        tc_l = QVBoxLayout(t_cook)
        self.web_cookies_tbl = _make_kv_table(["Cookie Name", "Secure", "HttpOnly", "SameSite"])
        tc_l.addWidget(self.web_cookies_tbl)
        tabs.addTab(t_cook, "Cookies")

        # Discovery Tab (robots/sitemap/tech)
        t_disc = QWidget()
        td_l = QVBoxLayout(t_disc)
        self.web_summary_tbl = _make_kv_table(["Website Property", "Details"])
        td_l.addWidget(self.web_summary_tbl)
        tabs.addTab(t_disc, "Summary && Discovery")

        # Raw Headers Tab
        t_raw = QWidget()
        tr_l = QVBoxLayout(t_raw)
        self.web_raw_headers_tbl = _make_kv_table(["Response Header", "Value"])
        tr_l.addWidget(self.web_raw_headers_tbl)
        tabs.addTab(t_raw, "All HTTP Headers")

        lay.addWidget(tabs, 1)
        return page

    # ------------------------------------------------------------------ PAGE 2: IP SCANNER
    def _build_ip_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(12)
        lay.addWidget(_page_header("IP & Domain Analyzer", "IPv4/IPv6 properties, reverse DNS, connectivity, geolocation, DNS records, and WHOIS intelligence."))

        row_cards = QHBoxLayout()
        row_cards.setSpacing(12)
        self.ip_primary_card = MetricCard("Primary IP", "—", "Resolved address", PALETTE["cyan"])
        self.ip_ping_card = MetricCard("Connectivity", "—", "ICMP echo check", PALETTE["success"])
        self.ip_geo_card = MetricCard("Location / Country", "—", "Geolocation API", PALETTE["accent"])
        for c in (self.ip_primary_card, self.ip_ping_card, self.ip_geo_card):
            row_cards.addWidget(c, 1)
        lay.addLayout(row_cards)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        left_w = QWidget()
        lw_l = QVBoxLayout(left_w)
        lw_l.setContentsMargins(0, 0, 6, 0)
        lw_l.addWidget(QLabel("IP PROPERTIES, rDNS & GEOLOCATION"))
        self.ip_props_tbl = _make_kv_table(["Property", "Value"])
        lw_l.addWidget(self.ip_props_tbl, 1)
        lw_l.addWidget(QLabel("WHOIS SUMMARY"))
        self.ip_whois_tbl = _make_kv_table(["Field", "Value"])
        lw_l.addWidget(self.ip_whois_tbl, 1)

        right_w = QWidget()
        rw_l = QVBoxLayout(right_w)
        rw_l.setContentsMargins(6, 0, 0, 0)
        rw_l.addWidget(QLabel("DNS RECORDS (A, AAAA, MX, NS, TXT, CAA, SOA)"))
        self.ip_dns_tbl = _make_kv_table(["Type", "Records"])
        rw_l.addWidget(self.ip_dns_tbl, 1)

        splitter.addWidget(left_w)
        splitter.addWidget(right_w)
        splitter.setSizes([520, 520])
        lay.addWidget(splitter, 1)
        return page

    # ------------------------------------------------------------------ PAGE 3: NETWORK ANALYSIS
    def _build_network_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(12)
        lay.addWidget(_page_header("Network & Port Analysis", "Safe, rate-limited TCP connect checks and optional Nmap -sV version detection for authorized targets."))

        ctrl_card = QFrame()
        ctrl_card.setProperty("card", True)
        cc_l = QHBoxLayout(ctrl_card)
        cc_l.setContentsMargins(14, 10, 14, 10)
        cc_l.setSpacing(10)
        cc_l.addWidget(QLabel("Authorized Ports:"))
        self.port_spec_input = QLineEdit(self.config.default_ports)
        self.port_spec_input.setPlaceholderText("e.g., 22,80,443,8000-8010 (capped at 128 ports)")
        self.btn_run_net = QPushButton("Run Network Scan")
        self.btn_run_net.setProperty("variant", "primary")
        self.btn_run_net.clicked.connect(lambda: self._run_profile_shortcut(ScanProfile.NETWORK))
        nmap_found = find_nmap_binary()
        self.lbl_nmap_badge = QLabel("Nmap: Available" if nmap_found else "Nmap: Fallback (TCP Socket)")
        self.lbl_nmap_badge.setProperty("role", "badge")
        cc_l.addWidget(self.port_spec_input, 1)
        cc_l.addWidget(self.lbl_nmap_badge)
        cc_l.addWidget(self.btn_run_net)
        lay.addWidget(ctrl_card)

        cards = QHBoxLayout()
        cards.setSpacing(12)
        self.net_open_card = MetricCard("Open Ports", "0", "Confirmed reachable", PALETTE["cyan"])
        self.net_exposure_card = MetricCard("Exposure Level", "—", "Service risk profile", PALETTE["medium"])
        self.net_method_card = MetricCard("Scan Method", "—", "Non-stealth connect", PALETTE["accent"])
        for c in (self.net_open_card, self.net_exposure_card, self.net_method_card):
            cards.addWidget(c, 1)
        lay.addLayout(cards)

        self.ports_tbl = _make_kv_table(["Port", "Protocol", "State", "Service", "Latency (ms)", "Version / Banner"])
        lay.addWidget(self.ports_tbl, 1)
        return page

    # ------------------------------------------------------------------ PAGE 4: VULNERABILITY ASSESSMENT
    def _build_vulnerability_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(12)
        lay.addWidget(_page_header("Vulnerability Assessment", "Evidence-backed non-destructive checks distinguishing confirmed issues from potential indicators."))

        self.vuln_summary_bar = QFrame()
        self.vuln_summary_bar.setProperty("card", True)
        vs_l = QHBoxLayout(self.vuln_summary_bar)
        vs_l.setContentsMargins(14, 10, 14, 10)
        vs_l.setSpacing(14)
        self.lbl_vuln_checks = QLabel("Checks performed: —")
        self.lbl_vuln_checks.setWordWrap(True)
        self.lbl_vuln_checks.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 11.5px;")
        self.lbl_vuln_conf = QLabel("Confirmed: 0 | Indicators: 0")
        self.lbl_vuln_conf.setProperty("role", "badge")
        vs_l.addWidget(self.lbl_vuln_checks, 1)
        vs_l.addWidget(self.lbl_vuln_conf)
        lay.addWidget(self.vuln_summary_bar)

        self.vuln_findings_panel = FindingsPanel(compact=False)
        lay.addWidget(self.vuln_findings_panel, 1)
        return page

    # ------------------------------------------------------------------ PAGE 5: RECONNAISSANCE
    def _build_recon_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(12)
        lay.addWidget(_page_header("Passive Reconnaissance", "Certificate Transparency subdomain discovery, technology markers, domain-to-IP mapping, and asset inventory."))

        cards = QHBoxLayout()
        cards.setSpacing(12)
        self.recon_base_card = MetricCard("Base Domain", "—", "CT log scope", PALETTE["cyan"])
        self.recon_subs_card = MetricCard("Subdomains Found", "0", "Source: crt.sh", PALETTE["accent"])
        self.recon_assets_card = MetricCard("Inventory Assets", "0", "Unique hosts/records", PALETTE["success"])
        for c in (self.recon_base_card, self.recon_subs_card, self.recon_assets_card):
            cards.addWidget(c, 1)
        lay.addLayout(cards)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        sub_box = QFrame()
        sub_box.setProperty("card", True)
        sb_l = QVBoxLayout(sub_box)
        sb_l.addWidget(QLabel("PASSIVE SUBDOMAINS (crt.sh)"))
        self.recon_sub_list = QListWidget()
        self.recon_sub_list.setStyleSheet(f"background:{PALETTE['bg_input']}; border:1px solid {PALETTE['border']}; border-radius:6px;")
        sb_l.addWidget(self.recon_sub_list)

        inv_box = QFrame()
        inv_box.setProperty("card", True)
        ib_l = QVBoxLayout(inv_box)
        ib_l.addWidget(QLabel("ASSET INVENTORY & IP MAPPING"))
        self.recon_asset_tbl = _make_kv_table(["Hostname", "Type", "Resolved IP(s)", "Source"])
        ib_l.addWidget(self.recon_asset_tbl)

        splitter.addWidget(sub_box)
        splitter.addWidget(inv_box)
        splitter.setSizes([340, 680])
        lay.addWidget(splitter, 1)
        return page

    # ------------------------------------------------------------------ PAGE 6: SCAN HISTORY
    def _build_history_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(12)
        lay.addWidget(_page_header("Scan History & Audit Trail", "SQLite-backed scan repository and immutable authorization audit log."))

        tabs = QTabWidget()

        # Scans tab
        scans_w = QWidget()
        sw_l = QVBoxLayout(scans_w)
        bar = QHBoxLayout()
        self.hist_search = QLineEdit()
        self.hist_search.setPlaceholderText("Search scan history by target or profile...")
        self.hist_search.textChanged.connect(self._refresh_history)
        btn_load = QPushButton("Load Selected")
        btn_load.setProperty("variant", "primary")
        btn_load.clicked.connect(self._load_selected_history)
        btn_del = QPushButton("Delete Selected")
        btn_del.setProperty("variant", "danger")
        btn_del.clicked.connect(self._delete_selected_history)
        btn_ref = QPushButton("Refresh")
        btn_ref.clicked.connect(self._refresh_history)
        bar.addWidget(self.hist_search, 1)
        bar.addWidget(btn_load)
        bar.addWidget(btn_del)
        bar.addWidget(btn_ref)
        sw_l.addLayout(bar)

        self.history_tbl = _make_kv_table(["ID", "Target", "Profile", "Score", "C / H / M / L", "Status", "Started (UTC)", "Duration"])
        self.history_tbl.doubleClicked.connect(self._load_selected_history)
        sw_l.addWidget(self.history_tbl, 1)
        tabs.addTab(scans_w, "Scan History")

        # Audit log tab
        audit_w = QWidget()
        aw_l = QVBoxLayout(audit_w)
        self.audit_tbl = _make_kv_table(["Timestamp (UTC)", "Event", "Target", "Analyst", "Details"])
        aw_l.addWidget(self.audit_tbl, 1)
        tabs.addTab(audit_w, "Authorization Audit Log")

        lay.addWidget(tabs, 1)
        return page

    # ------------------------------------------------------------------ PAGE 7: REPORTS
    def _build_reports_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(14)
        lay.addWidget(_page_header("Reports & Deliverables", "Generate consultancy-grade PDF reports, interactive Plotly HTML analytics, JSON, and CSV exports."))

        exp_card = QFrame()
        exp_card.setProperty("card", True)
        ec_l = QVBoxLayout(exp_card)
        ec_l.setContentsMargins(16, 14, 16, 14)
        ec_l.setSpacing(10)
        self.lbl_report_target = QLabel("Active scan: None loaded")
        self.lbl_report_target.setStyleSheet(f"font-size: 14px; font-weight: 600; color: {PALETTE['text_primary']};")
        ec_l.addWidget(self.lbl_report_target)

        btn_row = QHBoxLayout()
        btn_pdf = QPushButton("Generate PDF Report")
        btn_pdf.setProperty("variant", "primary")
        btn_pdf.clicked.connect(self.quick_export_pdf)
        btn_html = QPushButton("Export Interactive HTML (Plotly)")
        btn_html.clicked.connect(self._export_html)
        btn_json = QPushButton("Export JSON")
        btn_json.clicked.connect(self._export_json)
        btn_csv = QPushButton("Export Findings CSV")
        btn_csv.clicked.connect(self._export_csv)
        btn_folder = QPushButton("Open Reports Folder")
        btn_folder.setProperty("variant", "ghost")
        btn_folder.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(REPORTS_DIR.resolve()))))
        for b in (btn_pdf, btn_html, btn_json, btn_csv, btn_folder):
            btn_row.addWidget(b)
        btn_row.addStretch()
        ec_l.addLayout(btn_row)
        lay.addWidget(exp_card)

        list_card = QFrame()
        list_card.setProperty("card", True)
        lc_l = QVBoxLayout(list_card)
        lc_l.addWidget(QLabel("GENERATED REPORT FILES"))
        self.reports_tbl = _make_kv_table(["Filename", "Type", "Size (KB)", "Modified"])
        self.reports_tbl.doubleClicked.connect(self._open_selected_report)
        lc_l.addWidget(self.reports_tbl, 1)
        open_row = QHBoxLayout()
        open_row.addStretch()
        btn_open_file = QPushButton("Open Selected File")
        btn_open_file.clicked.connect(self._open_selected_report)
        open_row.addWidget(btn_open_file)
        lc_l.addLayout(open_row)
        lay.addWidget(list_card, 1)
        return page

    # ------------------------------------------------------------------ PAGE 8: SETTINGS
    def _build_settings_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(14)
        lay.addWidget(_page_header("Settings & Scope Governance", "Configure ethical guardrails, scope allowlists, conservative scan limits, accessibility, and local API."))

        grid = QGridLayout()
        grid.setSpacing(14)

        # Scope & Safety Card
        scope_card = QFrame()
        scope_card.setProperty("card", True)
        sf = QVBoxLayout(scope_card)
        sf.setContentsMargins(16, 14, 16, 14)
        sf.setSpacing(8)
        sf.addWidget(QLabel("ETHICAL & SCOPE CONTROLS"))
        self.chk_lab_mode = QCheckBox("Enable Authorized Lab Mode (allow private/RFC1918 && localhost)")
        self.chk_lab_mode.setChecked(self.config.allow_private_networks)
        self.chk_auth_gate = QCheckBox("Require explicit authorization confirmation dialog before scanning")
        self.chk_auth_gate.setChecked(self.config.require_auth_confirmation)
        self.chk_enforce_scope = QCheckBox("Enforce strict target scope allowlist (block targets not listed below)")
        self.chk_enforce_scope.setChecked(self.config.enforce_scope_allowlist)
        sf.addWidget(self.chk_lab_mode)
        sf.addWidget(self.chk_auth_gate)
        sf.addWidget(self.chk_enforce_scope)
        sf.addWidget(QLabel("Scope Allowlist (one domain, *.wildcard, IP, or CIDR per line):"))
        self.allowlist_edit = QPlainTextEdit("\n".join(self.config.scope_allowlist))
        self.allowlist_edit.setPlaceholderText("example.com\n*.example.com\n127.0.0.1")
        self.allowlist_edit.setMaximumHeight(110)
        sf.addWidget(self.allowlist_edit)
        grid.addWidget(scope_card, 0, 0)

        # Scanning Parameters Card
        scan_card = QFrame()
        scan_card.setProperty("card", True)
        sc_f = QFormLayout(scan_card)
        sc_f.setContentsMargins(16, 14, 16, 14)
        sc_f.setSpacing(9)
        hdr_s = QLabel("CONSERVATIVE SCAN DEFAULTS")
        hdr_s.setStyleSheet(f"font-weight: 600; color: {PALETTE['text_primary']};")
        sc_f.addRow(hdr_s)

        self.spn_timeout = QDoubleSpinBox()
        self.spn_timeout.setRange(1.0, 30.0)
        self.spn_timeout.setSingleStep(0.5)
        self.spn_timeout.setValue(self.config.request_timeout_sec)
        sc_f.addRow("Request Timeout (sec):", self.spn_timeout)

        self.spn_delay = QDoubleSpinBox()
        self.spn_delay.setRange(0.05, 5.0)
        self.spn_delay.setSingleStep(0.05)
        self.spn_delay.setValue(self.config.rate_limit_delay_sec)
        sc_f.addRow("Rate-Limit Delay (sec):", self.spn_delay)

        self.spn_workers = QSpinBox()
        self.spn_workers.setRange(1, 8)
        self.spn_workers.setValue(self.config.max_port_workers)
        sc_f.addRow("Max TCP Workers:", self.spn_workers)

        self.chk_nmap = QCheckBox("Use Nmap (-sT -sV --version-light) when installed")
        self.chk_nmap.setChecked(self.config.enable_nmap_if_available)
        sc_f.addRow(self.chk_nmap)

        self.chk_osint = QCheckBox("Enable passive OSINT (crt.sh Certificate Transparency)")
        self.chk_osint.setChecked(self.config.enable_external_osint)
        sc_f.addRow(self.chk_osint)

        self.chk_geo = QCheckBox("Enable public IP geolocation lookup (ip-api.com)")
        self.chk_geo.setChecked(self.config.geolocation_enabled)
        sc_f.addRow(self.chk_geo)

        self.chk_reduced_motion = QCheckBox("Reduced Motion (snap gauge immediately — accessibility)")
        self.chk_reduced_motion.setChecked(self.config.reduced_motion)
        sc_f.addRow(self.chk_reduced_motion)

        grid.addWidget(scan_card, 0, 1)

        # Branding & Local API Card
        brand_card = QFrame()
        brand_card.setProperty("card", True)
        bf = QFormLayout(brand_card)
        bf.setContentsMargins(16, 14, 16, 14)
        self.edit_analyst = QLineEdit(self.config.analyst_name)
        self.edit_org = QLineEdit(self.config.organization_name)
        bf.addRow("Report Analyst Name:", self.edit_analyst)
        bf.addRow("Organization Name:", self.edit_org)
        grid.addWidget(brand_card, 1, 0)

        api_card = QFrame()
        api_card.setProperty("card", True)
        af = QVBoxLayout(api_card)
        af.setContentsMargins(16, 14, 16, 14)
        af.setSpacing(8)
        af.addWidget(QLabel("OPTIONAL LOCAL REST API (127.0.0.1 ONLY)"))
        self.lbl_api_status = QLabel(f"Status: Stopped (http://{self.config.api_host}:{self.config.api_port})")
        self.lbl_api_status.setStyleSheet(f"color: {PALETTE['text_secondary']};")
        af.addWidget(self.lbl_api_status)
        api_btns = QHBoxLayout()
        self.btn_api_toggle = QPushButton("Start Local API")
        self.btn_api_toggle.clicked.connect(self._toggle_local_api)
        btn_api_docs = QPushButton("Open /docs")
        btn_api_docs.setProperty("variant", "ghost")
        btn_api_docs.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(f"http://127.0.0.1:{self.config.api_port}/docs")))
        api_btns.addWidget(self.btn_api_toggle)
        api_btns.addWidget(btn_api_docs)
        api_btns.addStretch()
        af.addLayout(api_btns)
        grid.addWidget(api_card, 1, 1)

        lay.addLayout(grid)

        save_row = QHBoxLayout()
        save_row.addStretch()
        btn_save = QPushButton("Save Settings")
        btn_save.setProperty("variant", "primary")
        btn_save.setMinimumHeight(36)
        btn_save.clicked.connect(self._save_settings)
        save_row.addWidget(btn_save)
        lay.addLayout(save_row)
        lay.addStretch()
        return _scroll_wrap(page)

    # ------------------------------------------------------------------ SCAN WORKFLOW
    def _run_profile_shortcut(self, profile: ScanProfile) -> None:
        self.profile_combo.setCurrentText(profile.value)
        self.start_scan_flow()

    def start_scan_flow(self) -> None:
        if self._scan_thread and self._scan_thread.isRunning():
            return  # Prevent duplicate concurrent submission (open-ui ref 1601041007)

        raw = self.target_input.text().strip()
        profile = self.profile_combo.currentText()
        validation = validate_target(raw, self.config, resolve_dns=True)

        if not validation.valid:
            QMessageBox.warning(self, "Target Validation / Scope Guard", validation.error_message)
            self.log_console.append_line(f"[SCOPE] BLOCKED '{raw}': {validation.error_message}")
            return

        analyst = self.config.analyst_name
        scope_note = "Authorized scan"
        if self.config.require_auth_confirmation:
            dlg = AuthorizationDialog(validation, profile, self.config.analyst_name, self)
            if dlg.exec() != QDialog.DialogCode.Accepted:
                self.log_console.append_line(f"[SCOPE] Scan cancelled by user at authorization gate: {validation.normalized_target}")
                return
            analyst = dlg.analyst_name
            scope_note = dlg.scope_note

        self._cancel_event = threading.Event()
        port_spec = self.port_spec_input.text().strip() or self.config.default_ports

        self.btn_scan.setEnabled(False)
        self.btn_run_net.setEnabled(False)
        self.btn_cancel.setEnabled(True)
        self.progress_bar.setValue(0)
        self.lbl_status.setText(f"Scanning {validation.normalized_target}...")
        self.log_console.setVisible(True)

        self._scan_thread = QThread(self)
        self._scan_worker = ScanWorker(
            config=self.config,
            db=self.db,
            raw_target=raw,
            profile=profile,
            authorized_by=analyst,
            scope_note=scope_note,
            port_spec=port_spec,
            cancel_event=self._cancel_event,
        )
        self._scan_worker.moveToThread(self._scan_thread)
        self._scan_thread.started.connect(self._scan_worker.run)
        self._scan_worker.progress.connect(self._on_scan_progress)
        self._scan_worker.log.connect(self.log_console.append_line)
        self._scan_worker.finished.connect(self._on_scan_finished)
        self._scan_worker.failed.connect(self._on_scan_failed)
        self._scan_worker.finished.connect(self._scan_thread.quit)
        self._scan_worker.failed.connect(self._scan_thread.quit)
        self._scan_thread.start()

    def cancel_scan(self) -> None:
        if self._cancel_event:
            self._cancel_event.set()
            self.lbl_status.setText("Cancelling scan gracefully...")

    def _on_scan_progress(self, pct: int, stage: str) -> None:
        self.progress_bar.setValue(pct)
        self.lbl_status.setText(stage)

    def _on_scan_finished(self, data: Dict[str, Any]) -> None:
        self.btn_scan.setEnabled(True)
        self.btn_run_net.setEnabled(True)
        self.btn_cancel.setEnabled(False)
        self.load_scan_data(data, announce=True)
        self._refresh_history()
        self._refresh_overview_stats()

    def _on_scan_failed(self, err: str) -> None:
        self.btn_scan.setEnabled(True)
        self.btn_run_net.setEnabled(True)
        self.btn_cancel.setEnabled(False)
        self.lbl_status.setText("Scan failed — see console for details.")
        self.log_console.append_line(f"[ERROR] {err}")
        QMessageBox.critical(self, "Scan Error", err)

    # ------------------------------------------------------------------ BIND DATA TO ALL VIEWS
    def load_scan_data(self, data: Dict[str, Any], announce: bool = True) -> None:
        self.current_scan = data
        target = data.get("normalized_target", "unknown")
        sb = data.get("score_breakdown") or {}
        score = sb.get("score")
        grade = sb.get("grade", "—")
        risk_level = sb.get("risk_level", "")
        findings = data.get("findings") or []

        self.target_input.setText(target)
        self.lbl_active_target_badge.setText(f"Target: {target}  •  {data.get('status', '').upper()}")
        self.lbl_report_target.setText(f"Active scan: {target}  |  Score: {score}/100 ({grade})  |  {len(findings)} finding(s)")
        self.score_gauge.set_score(score, grade, risk_level)
        self.lbl_score_note.setText(f"{data.get('profile', '')}\nCompleted in {data.get('duration_sec', 0)}s")

        # Overview KPIs
        open_ports = (data.get("ports") or {}).get("open_ports") or []
        self.kpi_findings.update_metric(str(len(findings)), f"{(sb.get('severity_counts') or {}).get('Critical', 0)} Critical / {(sb.get('severity_counts') or {}).get('High', 0)} High")
        self.kpi_confirmed.update_metric(str(sb.get("confirmed_count", 0)), f"{sb.get('indicator_count', 0)} potential indicator(s)")
        self.kpi_ports.update_metric(str(len(open_ports)), (data.get("ports") or {}).get("method", "Not scanned"))

        self.chart_severity.plot_severity_distribution(sb.get("severity_counts") or {})
        self.overview_findings.set_findings(findings[:8])
        self.vuln_findings_panel.set_findings(findings)

        # Vulnerability summary bar
        checks = (data.get("vulnerabilities") or {}).get("checks_performed") or []
        self.lbl_vuln_checks.setText(f"Check groups: {', '.join(checks) if checks else 'Base posture / headers / TLS checks'}")
        self.lbl_vuln_conf.setText(f"Confirmed: {sb.get('confirmed_count', 0)}  |  Potential Indicators: {sb.get('indicator_count', 0)}")

        # Website Analyzer view
        web = data.get("website") or {}
        ssl_i = data.get("ssl_info") or {}
        if web.get("reachable"):
            self.web_status_card.update_metric(str(web.get("status_code", "—")), str(web.get("scheme", "")).upper(), PALETTE["success"] if (web.get("status_code") or 500) < 400 else PALETTE["warning"])
            self.web_latency_card.update_metric(f"{web.get('response_time_ms', '—')} ms", f"{web.get('content_length', 0)} bytes")
            self.web_tech_card.update_metric(str(len(web.get("technologies") or [])), ", ".join((web.get("technologies") or [])[:2]) or "None detected")
        else:
            self.web_status_card.update_metric("—", "Not scanned / unreachable")
            self.web_latency_card.update_metric("—", "")
            self.web_tech_card.update_metric("0", "")

        if ssl_i.get("tls_available"):
            verified_txt = "Trusted Chain" if ssl_i.get("chain_verified") else "Verification Issue"
            self.web_tls_card.update_metric(str(ssl_i.get("protocol", "—")), verified_txt, PALETTE["success"] if ssl_i.get("chain_verified") else PALETTE["high"])
        else:
            self.web_tls_card.update_metric("None", "TLS not detected", PALETTE["text_muted"])

        _fill_kv_rows(self.web_headers_tbl, [(k, v) for k, v in (web.get("security_headers") or {}).items()])
        for r in range(self.web_headers_tbl.rowCount()):
            val_item = self.web_headers_tbl.item(r, 1)
            if val_item:
                val_item.setForeground(QBrush(QColor(PALETTE["critical"] if val_item.text() == "MISSING" else PALETTE["success"])))

        cert = ssl_i.get("certificate") or {}
        ssl_rows = [
            ("TLS Available", str(ssl_i.get("tls_available", False))),
            ("Chain Verified", str(ssl_i.get("chain_verified", False))),
            ("Protocol", str(ssl_i.get("protocol") or "N/A")),
            ("Cipher Suite", f"{ssl_i.get('cipher') or 'N/A'} ({ssl_i.get('cipher_bits') or '?'} bits)"),
            ("Subject", str(cert.get("subject") or "N/A")),
            ("Issuer", str(cert.get("issuer") or "N/A")),
            ("Valid From", str(cert.get("not_before") or "N/A")),
            ("Valid Until", f"{cert.get('not_after') or 'N/A'} ({cert.get('days_remaining', '?')} days left)"),
            ("Public Key", f"{cert.get('public_key_type') or ''} {cert.get('public_key_size') or ''}".strip() or "N/A"),
            ("Signature Algorithm", str(cert.get("signature_algorithm") or "N/A")),
            ("SAN Count", str(cert.get("san_count", 0))),
            ("SAN Samples", ", ".join((cert.get("san_dns") or [])[:12]) or "None"),
            ("Verification Error", str(ssl_i.get("verification_error") or "None")),
        ]
        _fill_kv_rows(self.web_ssl_tbl, ssl_rows)

        cookies = web.get("cookies") or []
        self.web_cookies_tbl.setRowCount(len(cookies))
        for i, ck in enumerate(cookies):
            self.web_cookies_tbl.setItem(i, 0, QTableWidgetItem(str(ck.get("name", ""))))
            for col, key in ((1, "secure"), (2, "httponly")):
                ok = bool(ck.get(key))
                it = QTableWidgetItem("Yes" if ok else "No")
                it.setForeground(QBrush(QColor(PALETTE["success"] if ok else PALETTE["high"])))
                self.web_cookies_tbl.setItem(i, col, it)
            self.web_cookies_tbl.setItem(i, 3, QTableWidgetItem(str(ck.get("samesite", ""))))

        web_sum_rows = [
            ("Final URL", str(web.get("final_url") or "N/A")),
            ("Page Title", str(web.get("page_title") or "N/A")),
            ("Server Header", str(web.get("server_header") or "Not disclosed")),
            ("X-Powered-By", str(web.get("powered_by") or "Not disclosed")),
            ("Detected Technologies", ", ".join(web.get("technologies") or []) or "None"),
            ("HTTP → HTTPS Redirect", str(web.get("http_redirects_to_https"))),
            ("robots.txt", f"Exists={web.get('robots_txt', {}).get('exists')} | Disallow count={len(web.get('robots_txt', {}).get('disallowed_paths') or [])}"),
            ("sitemap.xml", f"Exists={web.get('sitemap_xml', {}).get('exists')} | URLs={web.get('sitemap_xml', {}).get('url_count', 0)}"),
            ("security.txt", f"Exists={web.get('security_txt', {}).get('exists')}"),
            ("External Scripts", str(web.get("external_scripts_count", 0))),
            ("HTML Forms Found", str(len(web.get("forms_summary") or []))),
        ]
        _fill_kv_rows(self.web_summary_tbl, web_sum_rows)
        _fill_kv_rows(self.web_raw_headers_tbl, [(k, str(v)) for k, v in (web.get("headers") or {}).items()])

        # IP & DNS view
        ip_i = data.get("ip_info") or {}
        dns_i = data.get("dns_info") or {}
        geo = ip_i.get("geolocation") or {}
        ping = ip_i.get("ping") or {}
        self.ip_primary_card.update_metric(str(ip_i.get("primary_ip") or (data.get("resolved_ips") or ["—"])[0]), f"{len(data.get('resolved_ips') or [])} resolved IP(s)")
        ping_txt = "Reachable" if ping.get("reachable") is True else ("Filtered/No Reply" if ping.get("reachable") is False else "—")
        lat_txt = f"{ping.get('latency_ms')} ms" if ping.get("latency_ms") is not None else ping.get("note", "")
        self.ip_ping_card.update_metric(ping_txt, lat_txt)
        if geo.get("status") == "success":
            self.ip_geo_card.update_metric(str(geo.get("countryCode") or geo.get("country", "—")), f"{geo.get('city', '')} • {geo.get('isp', '')}"[:36])
        else:
            self.ip_geo_card.update_metric("—", str(geo.get("reason", "Unavailable"))[:36])

        ip_rows = []
        for det in (ip_i.get("ip_details") or []):
            ip_rows.append((f"IPv{det.get('version')} Address", f"{det.get('ip')} (private={det.get('is_private')}, global={det.get('is_global')})"))
        for ipk, rlist in (ip_i.get("reverse_dns") or {}).items():
            ip_rows.append((f"rDNS ({ipk})", ", ".join(rlist) or "(none)"))
        if geo.get("status") == "success":
            ip_rows.extend([
                ("Geo Country / City", f"{geo.get('country')}, {geo.get('regionName')}, {geo.get('city')}"),
                ("ISP / Org", f"{geo.get('isp')} / {geo.get('org')}"),
                ("ASN", str(geo.get("as"))),
                ("Coordinates", f"{geo.get('lat')}, {geo.get('lon')}"),
            ])
        _fill_kv_rows(self.ip_props_tbl, ip_rows)

        whois_d = ip_i.get("whois") or {}
        if whois_d.get("available"):
            _fill_kv_rows(self.ip_whois_tbl, [(k, str(v)) for k, v in whois_d.items() if k != "available" and v])
        else:
            _fill_kv_rows(self.ip_whois_tbl, [("WHOIS Status", str(whois_d.get("reason", "Not run")))])

        dns_rows = [(rt, ", ".join(str(x) for x in vals)) for rt, vals in (dns_i.get("records") or {}).items()]
        if dns_i.get("spf"):
            dns_rows.append(("SPF", str(dns_i["spf"])))
        if dns_i.get("dmarc"):
            dns_rows.append(("DMARC", str(dns_i["dmarc"])))
        if dns_i.get("dnssec_ds_present") is not None:
            dns_rows.append(("DNSSEC (DS)", "Present" if dns_i["dnssec_ds_present"] else "Not detected"))
        _fill_kv_rows(self.ip_dns_tbl, dns_rows)

        # Network / Ports view
        ports_d = data.get("ports") or {}
        self.net_open_card.update_metric(str(len(open_ports)), f"of {ports_d.get('ports_requested', 0)} checked")
        exp = str(ports_d.get("exposure_summary") or "—")
        exp_c = PALETTE["critical"] if exp == "High" else (PALETTE["medium"] if exp == "Moderate" else PALETTE["success"])
        self.net_exposure_card.update_metric(exp, "Perimeter risk level", exp_c)
        self.net_method_card.update_metric(str(ports_d.get("method") or "—"), "Non-stealth TCP")

        self.ports_tbl.setRowCount(len(open_ports))
        for i, op in enumerate(open_ports):
            self.ports_tbl.setItem(i, 0, QTableWidgetItem(str(op.get("port", ""))))
            self.ports_tbl.setItem(i, 1, QTableWidgetItem(str(op.get("protocol", "tcp")).upper()))
            st_it = QTableWidgetItem(str(op.get("state", "open")).upper())
            st_it.setForeground(QBrush(QColor(PALETTE["cyan"])))
            self.ports_tbl.setItem(i, 2, st_it)
            self.ports_tbl.setItem(i, 3, QTableWidgetItem(str(op.get("service", ""))))
            lat_v = f"{op.get('latency_ms'):.1f}" if isinstance(op.get("latency_ms"), (int, float)) else "—"
            self.ports_tbl.setItem(i, 4, QTableWidgetItem(lat_v))
            self.ports_tbl.setItem(i, 5, QTableWidgetItem(str(op.get("version") or op.get("banner") or "")))

        # Recon view
        rec = data.get("recon") or {}
        subs = rec.get("subdomains") or []
        assets = rec.get("asset_inventory") or []
        self.recon_base_card.update_metric(str(rec.get("base_domain") or "—"), "Passive scope")
        self.recon_subs_card.update_metric(str(len(subs)), "CT log entries")
        self.recon_assets_card.update_metric(str(len(assets)), "Mapped assets")
        self.recon_sub_list.clear()
        self.recon_sub_list.addItems(subs or ["(No passive subdomains recorded)"])

        self.recon_asset_tbl.setRowCount(len(assets))
        for i, a in enumerate(assets):
            self.recon_asset_tbl.setItem(i, 0, QTableWidgetItem(str(a.get("hostname", ""))))
            self.recon_asset_tbl.setItem(i, 1, QTableWidgetItem(str(a.get("type", ""))))
            ips_str = ", ".join(a.get("ips") or []) if isinstance(a.get("ips"), list) else str(a.get("ip", ""))
            self.recon_asset_tbl.setItem(i, 2, QTableWidgetItem(ips_str or "—"))
            self.recon_asset_tbl.setItem(i, 3, QTableWidgetItem(str(a.get("source", ""))))

        if announce:
            self.lbl_status.setText(f"Loaded {target} — Score {score}/100 ({grade}), {len(findings)} finding(s).")

    # ------------------------------------------------------------------ HISTORY & STATS
    def _refresh_overview_stats(self) -> None:
        st = self.db.get_stats()
        self.kpi_scans.update_metric(str(st["total_scans"]), f"{st['unique_targets']} unique target(s) • Avg {st['avg_score']}")
        self.chart_trend.plot_score_trend(st["recent_scores"])

    def _refresh_history(self) -> None:
        q = self.hist_search.text() if hasattr(self, "hist_search") else ""
        rows = self.db.list_scans(limit=100, search=q)
        self.history_tbl.setRowCount(len(rows))
        for i, r in enumerate(rows):
            self.history_tbl.setItem(i, 0, QTableWidgetItem(str(r["id"])))
            self.history_tbl.setItem(i, 1, QTableWidgetItem(str(r["normalized_target"])))
            self.history_tbl.setItem(i, 2, QTableWidgetItem(str(r["profile"])))
            sc_it = QTableWidgetItem(f"{r['score']}/100 ({r['grade']})" if r["score"] is not None else "—")
            sc_c = PALETTE["success"] if (r["score"] or 0) >= 80 else (PALETTE["medium"] if (r["score"] or 0) >= 60 else PALETTE["critical"])
            sc_it.setForeground(QBrush(QColor(sc_c)))
            self.history_tbl.setItem(i, 3, sc_it)
            counts = f"{r['critical_count']} / {r['high_count']} / {r['medium_count']} / {r['low_count']}"
            self.history_tbl.setItem(i, 4, QTableWidgetItem(counts))
            self.history_tbl.setItem(i, 5, QTableWidgetItem(str(r["status"]).upper()))
            self.history_tbl.setItem(i, 6, QTableWidgetItem(str(r["started_at"])))
            self.history_tbl.setItem(i, 7, QTableWidgetItem(f"{r['duration_sec']}s"))

        audits = self.db.list_audit_logs(limit=120)
        self.audit_tbl.setRowCount(len(audits))
        for i, a in enumerate(audits):
            self.audit_tbl.setItem(i, 0, QTableWidgetItem(str(a["timestamp"])))
            self.audit_tbl.setItem(i, 1, QTableWidgetItem(str(a["event_type"])))
            self.audit_tbl.setItem(i, 2, QTableWidgetItem(str(a["target"])))
            self.audit_tbl.setItem(i, 3, QTableWidgetItem(str(a["actor"])))
            self.audit_tbl.setItem(i, 4, QTableWidgetItem(str(a["details"])))

    def _selected_history_id(self) -> Optional[int]:
        sel = self.history_tbl.selectionModel().selectedRows()
        if not sel:
            return None
        it = self.history_tbl.item(sel[0].row(), 0)
        return int(it.text()) if it and it.text().isdigit() else None

    def _load_selected_history(self) -> None:
        sid = self._selected_history_id()
        if sid is None:
            return
        data = self.db.get_scan(sid)
        if data:
            self.load_scan_data(data, announce=True)
            self.switch_page(0)

    def _delete_selected_history(self) -> None:
        sid = self._selected_history_id()
        if sid is None:
            return
        ans = QMessageBox.question(self, "Delete Scan", f"Delete scan #{sid} and all associated findings from SQLite?")
        if ans == QMessageBox.StandardButton.Yes:
            self.db.delete_scan(sid)
            self._refresh_history()
            self._refresh_overview_stats()

    # ------------------------------------------------------------------ REPORTS
    def _ensure_scan_selected(self) -> Optional[Dict[str, Any]]:
        if not self.current_scan:
            QMessageBox.information(self, "No Scan Data", "Run a scan or load a saved scan from History before exporting a report.")
            return None
        return self.current_scan

    def quick_export_pdf(self) -> None:
        data = self._ensure_scan_selected()
        if not data:
            return
        try:
            out = generate_pdf_report(
                data,
                analyst_name=self.config.analyst_name,
                organization=self.config.organization_name,
            )
            self.log_console.append_line(f"[DONE] PDF report generated: {out}")
            self._refresh_reports_list()
            QMessageBox.information(self, "PDF Report Generated", f"Saved consultancy report to:\n{out}")
        except Exception as exc:
            QMessageBox.critical(self, "Report Error", f"Failed to generate PDF: {exc}")

    def _export_html(self) -> None:
        data = self._ensure_scan_selected()
        if not data:
            return
        try:
            out = export_plotly_html_summary(data)
            self.log_console.append_line(f"[DONE] Plotly HTML analytics exported: {out}")
            self._refresh_reports_list()
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(out.resolve())))
        except Exception as exc:
            QMessageBox.critical(self, "Export Error", str(exc))

    def _export_json(self) -> None:
        data = self._ensure_scan_selected()
        if not data:
            return
        out = export_json_report(data)
        self.log_console.append_line(f"[DONE] JSON exported: {out}")
        self._refresh_reports_list()

    def _export_csv(self) -> None:
        data = self._ensure_scan_selected()
        if not data:
            return
        out = export_csv_findings(data)
        self.log_console.append_line(f"[DONE] CSV findings exported: {out}")
        self._refresh_reports_list()

    def _refresh_reports_list(self) -> None:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        files = sorted(
            [p for p in REPORTS_DIR.iterdir() if p.is_file()],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        self.reports_tbl.setRowCount(len(files))
        from datetime import datetime

        for i, p in enumerate(files):
            st = p.stat()
            self.reports_tbl.setItem(i, 0, QTableWidgetItem(p.name))
            self.reports_tbl.setItem(i, 1, QTableWidgetItem(p.suffix.lstrip(".").upper()))
            self.reports_tbl.setItem(i, 2, QTableWidgetItem(f"{st.st_size / 1024:.1f}"))
            self.reports_tbl.setItem(i, 3, QTableWidgetItem(datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")))

    def _open_selected_report(self) -> None:
        sel = self.reports_tbl.selectionModel().selectedRows()
        if not sel:
            return
        name = self.reports_tbl.item(sel[0].row(), 0).text()
        target = (REPORTS_DIR / name).resolve()
        if target.exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(target)))

    # ------------------------------------------------------------------ SETTINGS & API
    def _refresh_scope_badge(self) -> None:
        if self.config.enforce_scope_allowlist and self.config.allow_private_networks:
            self.lbl_scope_mode.setText("STRICT + LAB MODE")
            self.lbl_scope_mode.setStyleSheet(f"font-size: 10px; font-weight: 700; color: {PALETTE['warning']};")
            self.lbl_scope_detail.setText(f"{len(self.config.scope_allowlist)} allowlist rule(s) • Local labs allowed")
        elif self.config.enforce_scope_allowlist:
            self.lbl_scope_mode.setText("STRICT SCOPE")
            self.lbl_scope_mode.setStyleSheet(f"font-size: 10px; font-weight: 700; color: {PALETTE['cyan']};")
            self.lbl_scope_detail.setText(f"{len(self.config.scope_allowlist)} allowlist rule(s) • Public only")
        elif self.config.allow_private_networks:
            self.lbl_scope_mode.setText("LAB MODE ACTIVE")
            self.lbl_scope_mode.setStyleSheet(f"font-size: 10px; font-weight: 700; color: {PALETTE['warning']};")
            self.lbl_scope_detail.setText("Private/localhost targets enabled")
        else:
            self.lbl_scope_mode.setText("PUBLIC ONLY")
            self.lbl_scope_mode.setStyleSheet(f"font-size: 10px; font-weight: 700; color: {PALETTE['success']};")
            self.lbl_scope_detail.setText("Private/internal ranges blocked")

    def _save_settings(self) -> None:
        self.config.allow_private_networks = self.chk_lab_mode.isChecked()
        self.config.require_auth_confirmation = self.chk_auth_gate.isChecked()
        self.config.enforce_scope_allowlist = self.chk_enforce_scope.isChecked()
        self.config.scope_allowlist = [
            line.strip() for line in self.allowlist_edit.toPlainText().splitlines() if line.strip()
        ]
        self.config.request_timeout_sec = float(self.spn_timeout.value())
        self.config.rate_limit_delay_sec = float(self.spn_delay.value())
        self.config.max_port_workers = int(self.spn_workers.value())
        self.config.enable_nmap_if_available = self.chk_nmap.isChecked()
        self.config.enable_external_osint = self.chk_osint.isChecked()
        self.config.geolocation_enabled = self.chk_geo.isChecked()
        self.config.reduced_motion = self.chk_reduced_motion.isChecked()
        self.config.analyst_name = self.edit_analyst.text().strip() or "Security Analyst"
        self.config.organization_name = self.edit_org.text().strip() or "CyberScope Research Lab"
        self.score_gauge.reduced_motion = self.config.reduced_motion

        save_config(self.config)
        self._refresh_scope_badge()
        self.log_console.append_line("[CORE] Settings saved successfully.")
        QMessageBox.information(self, "Settings Saved", "Configuration updated and persisted.")

    def _toggle_local_api(self) -> None:
        if self._api_proc and self._api_proc.poll() is None:
            self._api_proc.terminate()
            self._api_proc = None
            self.btn_api_toggle.setText("Start Local API")
            self.lbl_api_status.setText(f"Status: Stopped (http://127.0.0.1:{self.config.api_port})")
            self.log_console.append_line("[CORE] Local FastAPI server stopped.")
            return

        try:
            self._api_proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "uvicorn",
                    "api.local_api:app",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(self.config.api_port),
                ],
                cwd=str(Path(__file__).resolve().parent.parent),
            )
            self.btn_api_toggle.setText("Stop Local API")
            self.lbl_api_status.setText(f"Status: Running on http://127.0.0.1:{self.config.api_port}")
            self.log_console.append_line(f"[CORE] Local FastAPI server started on http://127.0.0.1:{self.config.api_port}")
        except Exception as exc:
            QMessageBox.warning(self, "Local API Error", f"Could not launch FastAPI server: {exc}")

    def closeEvent(self, event: Any) -> None:
        if self._cancel_event:
            self._cancel_event.set()
        if self._api_proc and self._api_proc.poll() is None:
            self._api_proc.terminate()
        super().closeEvent(event)
