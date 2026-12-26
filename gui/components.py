"""Reusable high-craft PySide6 UI widgets for CYBERSCOPE.

Design patterns adapted from 21ar/open-ui:
- SecurityScoreGauge (ref 1170541626, Runmo Readiness Meter): dark radial arc gauge
  with smooth easing deceleration and instant snap when reduced_motion is enabled.
- FindingsTable & persistent navigation states (ref 1601041007): crisp separation
  between selection state, detail inspection, and keyboard accessibility.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import matplotlib

matplotlib.use("QtAgg")
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure
from PySide6.QtCore import (
    QEasingCurve,
    QPointF,
    QRectF,
    Qt,
    QVariantAnimation,
    Signal,
)
from PySide6.QtGui import QBrush, QColor, QFont, QLinearGradient, QPainter, QPen
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from core.target_validation import TargetValidationResult
from gui.themes import FONT_MONO, PALETTE, SEVERITY_COLORS


class BrandLogoWidget(QWidget):
    """Compact crisp geometric vector emblem for CYBERSCOPE (no bitmap distortion)."""

    def __init__(self, size: int = 34, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setFixedSize(size, size)

    def paintEvent(self, event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        s = min(self.width(), self.height())
        rect = QRectF(2, 2, s - 4, s - 4)

        grad = QLinearGradient(rect.topLeft(), rect.bottomRight())
        grad.setColorAt(0.0, QColor(PALETTE["accent"]))
        grad.setColorAt(1.0, QColor(PALETTE["cyan"]))

        p.setPen(QPen(grad, 2.0))
        p.setBrush(QColor("#0E1726"))
        p.drawRoundedRect(rect, 8, 8)

        cx, cy = s / 2, s / 2
        r_outer = s * 0.28
        p.setPen(QPen(QColor(PALETTE["cyan"]), 1.8))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(QPointF(cx, cy), r_outer, r_outer)

        # Crosshair ticks
        p.setPen(QPen(QColor(PALETTE["accent_hover"]), 1.5))
        d1, d2 = s * 0.19, s * 0.36
        p.drawLine(QPointF(cx - d2, cy), QPointF(cx - d1, cy))
        p.drawLine(QPointF(cx + d1, cy), QPointF(cx + d2, cy))
        p.drawLine(QPointF(cx, cy - d2), QPointF(cx, cy - d1))
        p.drawLine(QPointF(cx, cy + d1), QPointF(cx, cy + d2))

        p.setBrush(QColor(PALETTE["cyan"]))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(QPointF(cx, cy), 2.5, 2.5)


class SecurityScoreGauge(QWidget):
    """Animated dark-mode radial security gauge (0–100) inspired by open-ui 1170541626."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._display_score: float = 0.0
        self._target_score: int = 0
        self._grade: str = "—"
        self._risk_label: str = "Awaiting Scan"
        self._has_data: bool = False
        self.reduced_motion: bool = False
        self.setMinimumSize(210, 195)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

        self._anim = QVariantAnimation(self)
        self._anim.setDuration(550)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._on_anim_value)

    def _on_anim_value(self, val: Any) -> None:
        self._display_score = float(val)
        self.update()

    def set_score(self, score: Optional[int], grade: str = "—", risk_label: str = "") -> None:
        if score is None:
            self._has_data = False
            self._target_score = 0
            self._display_score = 0.0
            self._grade = "—"
            self._risk_label = "Awaiting Scan"
            self.update()
            return

        self._has_data = True
        clamped = max(0, min(100, int(score)))
        self._target_score = clamped
        self._grade = grade
        self._risk_label = risk_label or ""

        self._anim.stop()
        if self.reduced_motion:
            self._display_score = float(clamped)
            self.update()
        else:
            self._anim.setStartValue(self._display_score)
            self._anim.setEndValue(float(clamped))
            self._anim.start()

    def _score_color(self, val: float) -> QColor:
        if not self._has_data:
            return QColor(PALETTE["text_muted"])
        if val >= 80:
            return QColor(PALETTE["success"])
        if val >= 65:
            return QColor(PALETTE["cyan"])
        if val >= 50:
            return QColor(PALETTE["medium"])
        return QColor(PALETTE["critical"])

    def paintEvent(self, event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        side = min(w - 24, h - 22)
        rect = QRectF((w - side) / 2, (h - side) / 2 - 4, side, side)

        # 240° sweep arc (from 210° down-left clockwise to -30° down-right)
        start_angle_deg = 210
        full_span_deg = -240

        track_pen = QPen(QColor("#1B2638"), 13, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        p.setPen(track_pen)
        p.drawArc(rect, start_angle_deg * 16, full_span_deg * 16)

        if self._has_data and self._display_score > 0:
            accent_c = self._score_color(self._display_score)
            arc_pen = QPen(accent_c, 13, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
            p.setPen(arc_pen)
            span = full_span_deg * (self._display_score / 100.0)
            p.drawArc(rect, start_angle_deg * 16, int(span * 16))

        # Score number
        p.setPen(QColor(PALETTE["text_primary"] if self._has_data else PALETTE["text_muted"]))
        score_font = QFont("Segoe UI", 32, QFont.Weight.Bold)
        p.setFont(score_font)
        center_text = str(int(round(self._display_score))) if self._has_data else "--"
        p.drawText(rect.adjusted(0, -14, 0, -14), Qt.AlignmentFlag.AlignCenter, center_text)

        # Grade & /100 sub-label
        p.setPen(QColor(PALETTE["text_secondary"]))
        sub_font = QFont("Segoe UI", 9, QFont.Weight.DemiBold)
        p.setFont(sub_font)
        grade_line = f"/ 100  •  GRADE {self._grade}" if self._has_data else "SECURITY SCORE"
        p.drawText(rect.adjusted(0, 32, 0, 12), Qt.AlignmentFlag.AlignCenter, grade_line)

        # Risk posture caption at bottom gap
        p.setPen(self._score_color(self._display_score))
        posture_font = QFont("Segoe UI", 10, QFont.Weight.Bold)
        p.setFont(posture_font)
        p.drawText(QRectF(0, rect.bottom() - 28, w, 24), Qt.AlignmentFlag.AlignCenter, self._risk_label)


class MetricCard(QFrame):
    """Crisp KPI card with micro-label, bold readout, accent indicator, and caption."""

    def __init__(
        self,
        title: str,
        value: str = "0",
        subtitle: str = "",
        accent_color: str = PALETTE["accent"],
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setProperty("card", True)
        self.setMinimumHeight(96)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 13, 16, 13)
        layout.setSpacing(4)

        top_row = QHBoxLayout()
        top_row.setSpacing(6)
        dot = QFrame()
        dot.setFixedSize(7, 7)
        dot.setStyleSheet(f"background-color: {accent_color}; border-radius: 3px; border: none;")
        lbl_title = QLabel(title.upper())
        lbl_title.setProperty("role", "metricLabel")
        top_row.addWidget(dot)
        top_row.addWidget(lbl_title)
        top_row.addStretch()
        layout.addLayout(top_row)

        self.lbl_value = QLabel(value)
        self.lbl_value.setProperty("role", "metricValue")
        layout.addWidget(self.lbl_value)

        self.lbl_subtitle = QLabel(subtitle)
        self.lbl_subtitle.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 11.5px;")
        layout.addWidget(self.lbl_subtitle)

    def update_metric(self, value: str, subtitle: Optional[str] = None, color: Optional[str] = None) -> None:
        self.lbl_value.setText(value)
        if subtitle is not None:
            self.lbl_subtitle.setText(subtitle)
        if color:
            self.lbl_value.setStyleSheet(f"font-size: 26px; font-weight: 700; color: {color};")


class DarkChartCanvas(QFrame):
    """Embedded Matplotlib canvas styled seamlessly into dark CYBERSCOPE cards."""

    def __init__(self, height: int = 230, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setProperty("card", True)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        self.fig = Figure(figsize=(5, 2.6), dpi=100, facecolor=PALETTE["bg_card"])
        self.canvas = FigureCanvas(self.fig)
        self.canvas.setStyleSheet("background-color: transparent;")
        self.canvas.setMinimumHeight(height)
        layout.addWidget(self.canvas)

    def plot_severity_distribution(self, counts: Dict[str, int]) -> None:
        self.fig.clear()
        ax = self.fig.add_subplot(111)
        ax.set_facecolor(PALETTE["bg_card"])
        labels = ["Critical", "High", "Medium", "Low", "Info"]
        keys = ["Critical", "High", "Medium", "Low", "Informational"]
        vals = [int(counts.get(k, 0)) for k in keys]
        bar_colors = [SEVERITY_COLORS[k] for k in keys]

        bars = ax.bar(labels, vals, color=bar_colors, width=0.56, edgecolor="none")
        ax.set_title("Findings by Severity", color=PALETTE["text_primary"], fontsize=10.5, fontweight="bold", pad=10, loc="left")
        max_v = max(vals) if vals else 0
        ax.set_ylim(0, max(4, max_v * 1.28))
        ax.tick_params(axis="x", colors=PALETTE["text_secondary"], labelsize=8.5)
        ax.tick_params(axis="y", colors=PALETTE["text_muted"], labelsize=8)
        ax.grid(axis="y", color="#1D2736", linestyle="--", linewidth=0.7)
        ax.set_axisbelow(True)
        for sp in ("top", "right"):
            ax.spines[sp].set_visible(False)
        ax.spines["left"].set_color(PALETTE["border"])
        ax.spines["bottom"].set_color(PALETTE["border"])
        for bar, v in zip(bars, vals):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                v + max(0.12, max_v * 0.04),
                str(v),
                ha="center",
                va="bottom",
                color=PALETTE["text_primary"],
                fontsize=8.5,
                fontweight="bold",
            )
        self.fig.tight_layout(pad=1.1)
        self.canvas.draw_idle()

    def plot_score_trend(self, recent_scores: List[Dict[str, Any]]) -> None:
        self.fig.clear()
        ax = self.fig.add_subplot(111)
        ax.set_facecolor(PALETTE["bg_card"])
        ax.set_title("Recent Scan Score Trend", color=PALETTE["text_primary"], fontsize=10.5, fontweight="bold", pad=10, loc="left")

        if not recent_scores:
            ax.text(0.5, 0.5, "No completed scans recorded yet", ha="center", va="center", color=PALETTE["text_muted"], fontsize=9.5, transform=ax.transAxes)
            ax.set_xticks([])
            ax.set_yticks([])
            for sp in ax.spines.values():
                sp.set_visible(False)
        else:
            xs = list(range(len(recent_scores)))
            ys = [int(r.get("score") or 0) for r in recent_scores]
            labels = [str(r.get("hostname", ""))[:10] for r in recent_scores]
            ax.plot(xs, ys, color=PALETTE["cyan"], linewidth=2.2, marker="o", markersize=5.5, markerfacecolor=PALETTE["accent"], markeredgecolor="#FFFFFF", markeredgewidth=0.8)
            ax.fill_between(xs, ys, color=PALETTE["cyan"], alpha=0.10)
            ax.set_ylim(0, 108)
            ax.set_xticks(xs)
            ax.set_xticklabels(labels, rotation=18, ha="right", color=PALETTE["text_secondary"], fontsize=7.8)
            ax.tick_params(axis="y", colors=PALETTE["text_muted"], labelsize=8)
            ax.grid(axis="y", color="#1D2736", linestyle="--", linewidth=0.7)
            for sp in ("top", "right"):
                ax.spines[sp].set_visible(False)
            ax.spines["left"].set_color(PALETTE["border"])
            ax.spines["bottom"].set_color(PALETTE["border"])
        self.fig.tight_layout(pad=1.1)
        self.canvas.draw_idle()


class FindingsPanel(QWidget):
    """Filterable findings table paired with an evidence & remediation inspector."""

    def __init__(self, compact: bool = False, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._all_findings: List[Dict[str, Any]] = []
        self._filtered: List[Dict[str, Any]] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(8)

        if not compact:
            toolbar = QHBoxLayout()
            toolbar.setSpacing(8)
            self.search_input = QLineEdit()
            self.search_input.setPlaceholderText("Filter findings by title, OWASP, asset, or evidence...")
            self.search_input.textChanged.connect(self._apply_filter)

            self.sev_filter = QComboBox()
            self.sev_filter.addItems(["All Severities", "Critical", "High", "Medium", "Low", "Informational"])
            self.sev_filter.currentIndexChanged.connect(self._apply_filter)

            self.conf_filter = QComboBox()
            self.conf_filter.addItems(["All Confidence", "Confirmed", "Potential Indicator"])
            self.conf_filter.currentIndexChanged.connect(self._apply_filter)

            self.lbl_count = QLabel("0 findings")
            self.lbl_count.setProperty("role", "badge")

            toolbar.addWidget(self.search_input, 1)
            toolbar.addWidget(self.sev_filter)
            toolbar.addWidget(self.conf_filter)
            toolbar.addWidget(self.lbl_count)
            root.addLayout(toolbar)
        else:
            self.search_input = None
            self.sev_filter = None
            self.conf_filter = None
            self.lbl_count = None

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Severity", "Confidence", "Title", "Category", "Affected Asset"])
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)

        self.inspector = QTextBrowser()
        self.inspector.setStyleSheet(
            f"background-color: {PALETTE['bg_input']}; border: 1px solid {PALETTE['border']}; "
            f"border-radius: 8px; padding: 10px; color: {PALETTE['text_primary']};"
        )
        self.inspector.setHtml(
            f"<span style='color:{PALETTE['text_muted']}'>Select any finding row to inspect collected evidence, OWASP mapping, and remediation guidance.</span>"
        )

        if compact:
            self.table.setMinimumHeight(180)
            root.addWidget(self.table)
            self.inspector.setVisible(False)
        else:
            splitter = QSplitter(Qt.Orientation.Vertical)
            splitter.addWidget(self.table)
            splitter.addWidget(self.inspector)
            splitter.setSizes([280, 210])
            root.addWidget(splitter, 1)

        self.table.itemSelectionChanged.connect(self._on_select)

    def set_findings(self, findings: List[Dict[str, Any]]) -> None:
        self._all_findings = list(findings or [])
        self._apply_filter()

    def _apply_filter(self) -> None:
        q = self.search_input.text().strip().lower() if self.search_input else ""
        sev_pick = self.sev_filter.currentText() if self.sev_filter else "All Severities"
        conf_pick = self.conf_filter.currentText() if self.conf_filter else "All Confidence"

        filtered = []
        for f in self._all_findings:
            if sev_pick != "All Severities" and f.get("severity") != sev_pick:
                continue
            if conf_pick != "All Confidence" and f.get("confidence") != conf_pick:
                continue
            if q:
                hay = " ".join(
                    str(f.get(k, ""))
                    for k in ("title", "category", "owasp_category", "cwe", "affected_asset", "evidence", "description")
                ).lower()
                if q not in hay:
                    continue
            filtered.append(f)

        self._filtered = filtered
        if self.lbl_count:
            self.lbl_count.setText(f"{len(filtered)} / {len(self._all_findings)} finding(s)")

        self.table.setRowCount(len(filtered))
        for row, f in enumerate(filtered):
            sev = str(f.get("severity", "Informational"))
            sev_item = QTableWidgetItem(sev.upper())
            sev_item.setForeground(QBrush(QColor(SEVERITY_COLORS.get(sev, PALETTE["info"]))))
            bold_font = QFont()
            bold_font.setBold(True)
            sev_item.setFont(bold_font)
            sev_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            conf = str(f.get("confidence", "Confirmed"))
            conf_item = QTableWidgetItem(conf)
            conf_item.setForeground(QBrush(QColor(PALETTE["cyan"] if conf == "Confirmed" else PALETTE["medium"])))

            self.table.setItem(row, 0, sev_item)
            self.table.setItem(row, 1, conf_item)
            self.table.setItem(row, 2, QTableWidgetItem(str(f.get("title", ""))))
            self.table.setItem(row, 3, QTableWidgetItem(str(f.get("category", ""))))
            self.table.setItem(row, 4, QTableWidgetItem(str(f.get("affected_asset", ""))))

    def _on_select(self) -> None:
        if not self.inspector.isVisible():
            return
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        if idx < 0 or idx >= len(self._filtered):
            return
        f = self._filtered[idx]
        sev = str(f.get("severity", "Informational"))
        sev_c = SEVERITY_COLORS.get(sev, PALETTE["info"])
        esc = lambda s: str(s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        refs_html = "".join(
            f"<li><a style='color:{PALETTE['cyan']}' href='{esc(r)}'>{esc(r)}</a></li>"
            for r in (f.get("references") or [])
        )
        html = f"""
        <div style='line-height:1.45;'>
          <span style='color:{sev_c}; font-weight:700;'>[{esc(sev.upper())}]</span>
          <span style='color:{PALETTE['text_primary']}; font-size:14px; font-weight:700;'> {esc(f.get('title'))}</span>
          <span style='color:{PALETTE['text_muted']}; font-size:11px;'> &nbsp;({esc(f.get('finding_id'))} • {esc(f.get('confidence'))} • {esc(f.get('module'))})</span>
          <p style='margin:6px 0; color:{PALETTE['text_secondary']};'><b>OWASP / CWE:</b> {esc(f.get('owasp_category') or 'N/A')} | {esc(f.get('cwe') or 'N/A')}</p>
          <p style='margin:6px 0;'><b>Description:</b> {esc(f.get('description'))}</p>
          <p style='margin:6px 0;'><b>Collected Evidence:</b><br/>
          <span style='font-family:{FONT_MONO}; background:{PALETTE['bg_console']}; color:{PALETTE['cyan']};'>{esc(f.get('evidence'))}</span></p>
          <p style='margin:6px 0;'><b>Remediation:</b> <span style='color:#D1FAE5;'>{esc(f.get('remediation'))}</span></p>
          {f'<ul style="margin:4px 0;">{refs_html}</ul>' if refs_html else ''}
        </div>
        """
        self.inspector.setHtml(html)


class LogConsole(QFrame):
    """Streaming monospace log console with clear/copy controls."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setProperty("card", True)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(6)

        hdr = QHBoxLayout()
        title = QLabel("LIVE ACTIVITY CONSOLE")
        title.setProperty("role", "metricLabel")
        self.btn_clear = QPushButton("Clear")
        self.btn_clear.setProperty("variant", "ghost")
        self.btn_clear.setFixedHeight(24)
        hdr.addWidget(title)
        hdr.addStretch()
        hdr.addWidget(self.btn_clear)
        layout.addLayout(hdr)

        self.editor = QPlainTextEdit()
        self.editor.setObjectName("LogConsole")
        self.editor.setReadOnly(True)
        self.editor.setMaximumBlockCount(1000)
        layout.addWidget(self.editor)

        self.btn_clear.clicked.connect(self.editor.clear)

    def append_line(self, message: str) -> None:
        color = "#B8CAE0"
        if "[ERROR]" in message or "BLOCKED" in message:
            color = PALETTE["critical"]
        elif "[DONE]" in message:
            color = PALETTE["success"]
        elif "[VULN]" in message or "Warning" in message or "[SCOPE]" in message:
            color = PALETTE["warning"]
        elif "[SSL]" in message or "[PORTS]" in message:
            color = PALETTE["cyan"]
        elif "[CORE]" in message:
            color = PALETTE["accent_hover"]

        escaped = message.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        self.editor.appendHtml(f"<span style='color:{color};'>{escaped}</span>")
        sb = self.editor.verticalScrollBar()
        sb.setValue(sb.maximum())


class AuthorizationDialog(QDialog):
    """Explicit ethical authorization gate shown prior to executing scans."""

    def __init__(
        self,
        validation: TargetValidationResult,
        profile_name: str,
        default_analyst: str,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Authorization & Scope Verification")
        self.setMinimumWidth(480)
        self.setModal(True)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        hdr = QLabel("Confirm Authorized Security Assessment")
        hdr.setStyleSheet(f"font-size: 16px; font-weight: 700; color: {PALETTE['text_primary']};")
        layout.addWidget(hdr)

        info_box = QFrame()
        info_box.setProperty("cardElevated", True)
        ib_lay = QVBoxLayout(info_box)
        ib_lay.setContentsMargins(12, 10, 12, 10)
        ib_lay.setSpacing(4)
        ips = ", ".join(validation.resolved_ips[:4]) or "Pending / unresolved"
        ib_lay.addWidget(QLabel(f"<b>Target:</b> <span style='color:{PALETTE['cyan']}'>{validation.normalized_target}</span>"))
        ib_lay.addWidget(QLabel(f"<b>Type:</b> {validation.target_type.upper()}  |  <b>Resolved IP(s):</b> {ips}"))
        ib_lay.addWidget(QLabel(f"<b>Profile:</b> {profile_name}"))
        if validation.is_private_or_local:
            warn = QLabel("Authorized Lab Mode: Target is a private/loopback address.")
            warn.setStyleSheet(f"color: {PALETTE['warning']}; font-weight: 600;")
            ib_lay.addWidget(warn)
        layout.addWidget(info_box)

        note = QLabel(
            "CYBERSCOPE performs strictly non-destructive, rate-limited checks. "
            "Confirm that you own this target or hold explicit written permission to assess it. "
            "This confirmation will be recorded in the audit log."
        )
        note.setWordWrap(True)
        note.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 12px;")
        layout.addWidget(note)

        self.analyst_edit = QLineEdit(default_analyst)
        self.analyst_edit.setPlaceholderText("Analyst name / ID")
        self.scope_edit = QLineEdit("Written authorization / authorized lab target")
        self.scope_edit.setPlaceholderText("Ticket ID, engagement reference, or lab authorization note")
        layout.addWidget(QLabel("Analyst Name:"))
        layout.addWidget(self.analyst_edit)
        layout.addWidget(QLabel("Authorization Reference / Note:"))
        layout.addWidget(self.scope_edit)

        self.chk_confirm = QCheckBox("I confirm I am explicitly authorized to scan this target within scope.")
        layout.addWidget(self.chk_confirm)

        btns = QHBoxLayout()
        btns.addStretch()
        btn_cancel = QPushButton("Cancel")
        btn_cancel.setProperty("variant", "ghost")
        self.btn_proceed = QPushButton("Authorize & Start Scan")
        self.btn_proceed.setProperty("variant", "primary")
        self.btn_proceed.setEnabled(False)
        btns.addWidget(btn_cancel)
        btns.addWidget(self.btn_proceed)
        layout.addLayout(btns)

        self.chk_confirm.toggled.connect(self.btn_proceed.setEnabled)
        btn_cancel.clicked.connect(self.reject)
        self.btn_proceed.clicked.connect(self.accept)

    @property
    def analyst_name(self) -> str:
        return self.analyst_edit.text().strip() or "Security Analyst"

    @property
    def scope_note(self) -> str:
        return self.scope_edit.text().strip() or "Authorized via GUI gate"
