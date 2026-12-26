"""Consultancy-grade report generation: ReportLab PDF, JSON, CSV, and Plotly HTML."""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm, mm
from reportlab.platypus import (
    HRFlowable,
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from config.settings import REPORTS_DIR

# Brand palette for PDF deliverables
PDF_DARK = colors.HexColor("#0F172A")
PDF_ACCENT = colors.HexColor("#0284C7")
PDF_CYAN = colors.HexColor("#0891B2")
PDF_SLATE = colors.HexColor("#475569")
PDF_LIGHT_BG = colors.HexColor("#F1F5F9")
PDF_BORDER = colors.HexColor("#CBD5E1")

SEV_COLORS_HEX = {
    "Critical": "#DC2626",
    "High": "#EA580C",
    "Medium": "#D97706",
    "Low": "#0284C7",
    "Informational": "#64748B",
}


def _safe_filename(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_")[:60] or "target"


def _esc(text: Any) -> str:
    s = str(text if text is not None else "")
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _build_severity_chart_png(sev_counts: Dict[str, int]) -> io.BytesIO:
    """Render clean high-DPI horizontal bar chart of findings by severity."""
    labels = ["Critical", "High", "Medium", "Low", "Informational"]
    values = [int(sev_counts.get(k, 0)) for k in labels]
    bar_colors = [SEV_COLORS_HEX[k] for k in labels]

    fig, ax = plt.subplots(figsize=(6.2, 2.5), dpi=160)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#F8FAFC")
    y_pos = list(range(len(labels)))
    bars = ax.barh(y_pos, values, color=bar_colors, height=0.58, edgecolor="none")
    ax.set_yticks(y_pos)
    ax.set_yticklabels(labels, fontsize=9, color="#1E293B", fontweight="bold")
    ax.invert_yaxis()
    ax.set_xlabel("Finding Count", fontsize=8.5, color="#475569")
    ax.set_title("Findings Distribution by Severity", fontsize=10, color="#0F172A", fontweight="bold", pad=8)
    max_v = max(values) if values else 1
    ax.set_xlim(0, max(3, max_v * 1.25))
    ax.grid(axis="x", linestyle="--", alpha=0.35, color="#94A3B8")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#CBD5E1")
    ax.spines["bottom"].set_color("#CBD5E1")
    for bar, v in zip(bars, values):
        ax.text(v + max(0.08, max_v * 0.025), bar.get_y() + bar.get_height() / 2, str(v),
                va="center", fontsize=8.5, color="#0F172A", fontweight="bold")
    plt.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=160)
    plt.close(fig)
    buf.seek(0)
    return buf


def _draw_page_chrome(canvas: Any, doc: Any) -> None:
    """Header & footer bar on content pages."""
    canvas.saveState()
    w, h = A4
    if doc.page > 1:
        canvas.setStrokeColor(PDF_BORDER)
        canvas.setLineWidth(0.5)
        canvas.line(1.8 * cm, h - 1.45 * cm, w - 1.8 * cm, h - 1.45 * cm)
        canvas.setFont("Helvetica-Bold", 7.5)
        canvas.setFillColor(PDF_ACCENT)
        canvas.drawString(1.8 * cm, h - 1.25 * cm, "CYBERSCOPE")
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(PDF_SLATE)
        canvas.drawRightString(w - 1.8 * cm, h - 1.25 * cm, "Authorized Security Assessment Report")
    canvas.setStrokeColor(PDF_BORDER)
    canvas.setLineWidth(0.5)
    canvas.line(1.8 * cm, 1.35 * cm, w - 1.8 * cm, 1.35 * cm)
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(PDF_SLATE)
    canvas.drawString(1.8 * cm, 0.9 * cm, "CONFIDENTIAL — AUTHORIZED TESTING ONLY")
    canvas.drawRightString(w - 1.8 * cm, 0.9 * cm, f"Page {doc.page}")
    canvas.restoreState()


def generate_pdf_report(
    scan_data: Dict[str, Any],
    output_path: Optional[Path] = None,
    analyst_name: str = "Security Analyst",
    organization: str = "CyberScope Research Lab",
) -> Path:
    """Create a professional consultancy-style PDF report from a ScanResult dict."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    if output_path is None:
        host_tag = _safe_filename(scan_data.get("hostname", "target"))
        ts_tag = _safe_filename(str(scan_data.get("started_at", ""))[:19])
        output_path = REPORTS_DIR / f"CYBERSCOPE_{host_tag}_{ts_tag}.pdf"
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=1.8 * cm,
        rightMargin=1.8 * cm,
        topMargin=1.9 * cm,
        bottomMargin=1.8 * cm,
        title=f"CYBERSCOPE Security Assessment — {scan_data.get('normalized_target', '')}",
        author=analyst_name,
    )

    styles = getSampleStyleSheet()
    s_brand = ParagraphStyle("Brand", parent=styles["Normal"], fontSize=11, textColor=PDF_CYAN, fontName="Helvetica-Bold", spaceAfter=6)
    s_title = ParagraphStyle("Title", parent=styles["Title"], fontSize=26, textColor=PDF_DARK, fontName="Helvetica-Bold", alignment=0, leading=30, spaceAfter=8)
    s_subtitle = ParagraphStyle("Subtitle", parent=styles["Normal"], fontSize=12, textColor=PDF_SLATE, leading=16, spaceAfter=18)
    s_h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=14, textColor=PDF_DARK, fontName="Helvetica-Bold", spaceBefore=14, spaceAfter=6)
    s_h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=11, textColor=PDF_ACCENT, fontName="Helvetica-Bold", spaceBefore=10, spaceAfter=4)
    s_body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9.2, textColor=colors.HexColor("#1E293B"), leading=13, spaceAfter=5)
    s_mono = ParagraphStyle("Mono", parent=styles["Normal"], fontSize=7.8, fontName="Courier", textColor=colors.HexColor("#0F172A"), leading=10.5)
    s_small = ParagraphStyle("Small", parent=styles["Normal"], fontSize=8, textColor=PDF_SLATE, leading=11)

    sb = scan_data.get("score_breakdown") or {}
    score = sb.get("score", "N/A")
    grade = sb.get("grade", "-")
    risk_level = sb.get("risk_level", "Unknown")
    sev_counts = sb.get("severity_counts") or {}
    findings: List[Dict[str, Any]] = list(scan_data.get("findings") or [])

    story: List[Any] = []

    # ---- COVER PAGE ----
    story.append(Spacer(1, 2.2 * cm))
    story.append(Paragraph("CYBERSCOPE // INTELLIGENT SECURITY ANALYZER", s_brand))
    story.append(HRFlowable(width="100%", thickness=2.2, color=PDF_ACCENT, spaceAfter=18))
    story.append(Paragraph("Security Assessment Report", s_title))
    story.append(Paragraph(f"Authorized Technical Evaluation for <b>{_esc(scan_data.get('normalized_target', ''))}</b>", s_subtitle))

    # Score banner table
    score_hex = "#16A34A" if (isinstance(score, int) and score >= 80) else (
        "#D97706" if (isinstance(score, int) and score >= 60) else "#DC2626"
    )
    score_tbl = Table(
        [
            [
                Paragraph(f"<font size=9 color='#64748B'>SECURITY SCORE</font><br/><font size=28 color='{score_hex}'><b>{score}/100</b></font>", s_body),
                Paragraph(f"<font size=9 color='#64748B'>GRADE</font><br/><font size=26 color='#0F172A'><b>{_esc(grade)}</b></font>", s_body),
                Paragraph(f"<font size=9 color='#64748B'>POSTURE</font><br/><font size=13 color='#0F172A'><b>{_esc(risk_level)}</b></font><br/><font size=8 color='#475569'>{len(findings)} total finding(s)</font>", s_body),
            ]
        ],
        colWidths=[5.8 * cm, 4.0 * cm, 7.6 * cm],
    )
    score_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), PDF_LIGHT_BG),
                ("BOX", (0, 0), (-1, -1), 0.75, PDF_BORDER),
                ("LINEBEFORE", (1, 0), (-1, -1), 0.5, PDF_BORDER),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 14),
            ]
        )
    )
    story.append(score_tbl)
    story.append(Spacer(1, 1.4 * cm))

    meta_rows = [
        ["Target Input", _esc(scan_data.get("target_input", ""))],
        ["Normalized Target", _esc(scan_data.get("normalized_target", ""))],
        ["Resolved IP(s)", _esc(", ".join(scan_data.get("resolved_ips") or []) or "Unresolved")],
        ["Scan Profile", _esc(scan_data.get("profile", ""))],
        ["Scan Status", _esc(str(scan_data.get("status", "")).upper())],
        ["Scan Date (UTC)", _esc(scan_data.get("started_at", ""))],
        ["Duration", f"{scan_data.get('duration_sec', 0)} seconds"],
        ["Prepared By", _esc(scan_data.get("authorized_by") or analyst_name)],
        ["Organization", _esc(organization)],
        ["Scope Authorization", _esc(scan_data.get("scope_note", "Authorized scope"))],
    ]
    meta_tbl = Table(meta_rows, colWidths=[5.0 * cm, 12.4 * cm])
    meta_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E2E8F0")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.8),
                ("TEXTCOLOR", (0, 0), (-1, -1), PDF_DARK),
                ("GRID", (0, 0), (-1, -1), 0.4, PDF_BORDER),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(meta_tbl)
    story.append(Spacer(1, 1.8 * cm))
    story.append(
        Paragraph(
            "<b>Ethical Notice:</b> This assessment was executed strictly against an explicitly authorized target using "
            "non-destructive, rate-limited inspection methods. No exploitation, brute forcing, denial-of-service, or "
            "access-control bypass techniques were performed.",
            s_small,
        )
    )
    story.append(PageBreak())

    # ---- 1. EXECUTIVE SUMMARY ----
    story.append(Paragraph("1. Executive Summary", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.8, color=PDF_ACCENT, spaceAfter=8))
    story.append(
        Paragraph(
            f"CYBERSCOPE conducted an authorized <b>{_esc(scan_data.get('profile', 'security'))}</b> assessment of "
            f"<b>{_esc(scan_data.get('normalized_target', ''))}</b> on {_esc(scan_data.get('started_at', ''))}. "
            f"The target achieved an overall security posture score of <b>{score}/100 (Grade {_esc(grade)} — {_esc(risk_level)})</b>, "
            f"based on <b>{len(findings)}</b> unique observation(s): "
            f"{sb.get('confirmed_count', 0)} confirmed finding(s) and {sb.get('indicator_count', 0)} potential indicator(s).",
            s_body,
        )
    )

    chart_buf = _build_severity_chart_png(sev_counts)
    story.append(Spacer(1, 4 * mm))
    story.append(Image(chart_buf, width=15.5 * cm, height=6.25 * cm))
    story.append(Spacer(1, 4 * mm))

    if sb.get("methodology_note"):
        story.append(Paragraph(f"<b>Scoring Methodology:</b> {_esc(sb['methodology_note'])}", s_small))

    # ---- 2. METHODOLOGY & SCOPE ----
    story.append(Paragraph("2. Methodology, Scope & Limitations", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.8, color=PDF_ACCENT, spaceAfter=8))
    story.append(
        Paragraph(
            "Testing followed a structured, non-destructive reconnaissance and posture-audit workflow aligned with "
            "OWASP Web Security Testing Guide (WSTG) principles: (1) scope & authorization verification, "
            "(2) DNS & passive asset intelligence, (3) HTTP/HTTPS header, cookie, and configuration analysis, "
            "(4) SSL/TLS protocol and X.509 certificate inspection, (5) authorized conservative TCP port/service checks, "
            "and (6) automated risk scoring.",
            s_body,
        )
    )
    for lim in scan_data.get("limitations") or []:
        story.append(Paragraph(f"• {_esc(lim)}", s_body))

    # ---- 3. TECHNICAL PROFILE ----
    story.append(Paragraph("3. Target Profile: Technologies, DNS & TLS", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.8, color=PDF_ACCENT, spaceAfter=8))

    web = scan_data.get("website") or {}
    if web.get("reachable"):
        story.append(Paragraph("3.1 Web Application Overview", s_h2))
        tech_list = ", ".join(web.get("technologies") or []) or "None identified"
        web_rows = [
            ["Final URL", _esc(web.get("final_url", ""))],
            ["HTTP Status", f"{web.get('status_code', '')} {_esc(web.get('reason', ''))}"],
            ["Response Time", f"{web.get('response_time_ms', 'N/A')} ms"],
            ["Page Title", _esc(web.get("page_title", "") or "(none)")],
            ["Detected Technologies", _esc(tech_list)],
            ["robots.txt / sitemap.xml", f"robots.txt={'Yes' if web.get('robots_txt', {}).get('exists') else 'No'} | sitemap.xml={'Yes' if web.get('sitemap_xml', {}).get('exists') else 'No'}"],
        ]
        t_web = Table(web_rows, colWidths=[4.6 * cm, 12.8 * cm])
        t_web.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, -1), PDF_LIGHT_BG), ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 8.2), ("GRID", (0, 0), (-1, -1), 0.35, PDF_BORDER), ("PADDING", (0, 0), (-1, -1), 5)]))
        story.append(t_web)

    ssl_info = scan_data.get("ssl_info") or {}
    if ssl_info.get("tls_available"):
        cert = ssl_info.get("certificate") or {}
        story.append(Paragraph("3.2 SSL/TLS Configuration", s_h2))
        ssl_rows = [
            ["Protocol / Cipher", f"{_esc(ssl_info.get('protocol'))} | {_esc(ssl_info.get('cipher'))} ({ssl_info.get('cipher_bits')} bits)"],
            ["Chain Verified", "Yes" if ssl_info.get("chain_verified") else f"No ({_esc(ssl_info.get('verification_error', ''))[:100]})"],
            ["Subject", _esc(cert.get("subject", "N/A"))],
            ["Issuer", _esc(cert.get("issuer", "N/A"))],
            ["Validity / Days Left", f"{_esc(cert.get('not_after', 'N/A'))} ({cert.get('days_remaining', 'N/A')} days)"],
            ["Public Key / Sig Alg", f"{_esc(cert.get('public_key_type', ''))} {cert.get('public_key_size', '')} / {_esc(cert.get('signature_algorithm', ''))}"],
        ]
        t_ssl = Table(ssl_rows, colWidths=[4.6 * cm, 12.8 * cm])
        t_ssl.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, -1), PDF_LIGHT_BG), ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 8.2), ("GRID", (0, 0), (-1, -1), 0.35, PDF_BORDER), ("PADDING", (0, 0), (-1, -1), 5)]))
        story.append(t_ssl)

    dns_info = scan_data.get("dns_info") or {}
    if dns_info.get("records"):
        story.append(Paragraph("3.3 DNS Records", s_h2))
        dns_rows = [["Type", "Values"]]
        for rtype, vals in dns_info["records"].items():
            dns_rows.append([_esc(rtype), _esc(", ".join(str(v) for v in vals[:6]))])
        t_dns = Table(dns_rows, colWidths=[2.4 * cm, 15.0 * cm])
        t_dns.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), PDF_DARK), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 8.0), ("GRID", (0, 0), (-1, -1), 0.35, PDF_BORDER), ("PADDING", (0, 0), (-1, -1), 4.5)]))
        story.append(t_dns)

    # ---- 4. NETWORK & OPEN PORTS ----
    ports_info = scan_data.get("ports") or {}
    ip_info = scan_data.get("ip_info") or {}
    story.append(Paragraph("4. Network Exposure & Discovered Services", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.8, color=PDF_ACCENT, spaceAfter=8))
    geo = ip_info.get("geolocation") or {}
    if geo.get("status") == "success":
        story.append(Paragraph(f"<b>Geolocation / ASN:</b> {_esc(geo.get('city', ''))}, {_esc(geo.get('country', ''))} — {_esc(geo.get('isp', ''))} ({_esc(geo.get('as', ''))})", s_body))
    open_ports = ports_info.get("open_ports") or []
    if open_ports:
        p_rows = [["Port", "Proto", "State", "Service", "Version / Banner"]]
        for op in open_ports:
            p_rows.append([str(op.get("port")), _esc(op.get("protocol", "tcp")), _esc(op.get("state", "open")), _esc(op.get("service", "")), _esc((op.get("version") or op.get("banner") or "")[:75])])
        t_ports = Table(p_rows, colWidths=[1.8 * cm, 1.8 * cm, 1.9 * cm, 3.3 * cm, 8.6 * cm])
        t_ports.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), PDF_DARK), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 8.0), ("GRID", (0, 0), (-1, -1), 0.35, PDF_BORDER), ("PADDING", (0, 0), (-1, -1), 4.5)]))
        story.append(t_ports)
    else:
        story.append(Paragraph("No open TCP ports were detected in the authorized scan list (or port scanning was not part of this profile).", s_body))

    recon = scan_data.get("recon") or {}
    subs = recon.get("subdomains") or []
    if subs:
        story.append(Paragraph(f"<b>Passive Subdomains ({len(subs)} shown via crt.sh):</b> {_esc(', '.join(subs[:25]))}", s_small))

    # ---- 5. DETAILED FINDINGS ----
    story.append(PageBreak())
    story.append(Paragraph("5. Detailed Security Findings & Remediation", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.8, color=PDF_ACCENT, spaceAfter=8))

    if not findings:
        story.append(Paragraph("No security findings were recorded for this assessment scope.", s_body))
    else:
        for idx, f in enumerate(findings, 1):
            sev = str(f.get("severity", "Informational"))
            conf = str(f.get("confidence", "Confirmed"))
            hex_c = SEV_COLORS_HEX.get(sev, "#64748B")
            hdr_tbl = Table(
                [
                    [
                        Paragraph(f"<b>{idx}. {_esc(f.get('title', ''))}</b><br/><font size=7.5 color='#64748B'>{_esc(f.get('finding_id', ''))} | {_esc(f.get('category', ''))} | {_esc(conf)}</font>", s_body),
                        Paragraph(f"<font color='white'><b>{_esc(sev.upper())}</b></font>", ParagraphStyle("Badge", parent=s_body, alignment=1, fontSize=8)),
                    ]
                ],
                colWidths=[14.2 * cm, 3.2 * cm],
            )
            hdr_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (0, 0), PDF_LIGHT_BG),
                        ("BACKGROUND", (1, 0), (1, 0), colors.HexColor(hex_c)),
                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                        ("BOX", (0, 0), (-1, -1), 0.5, PDF_BORDER),
                        ("PADDING", (0, 0), (-1, -1), 6),
                    ]
                )
            )
            detail_rows = [
                ["Affected Asset", _esc(f.get("affected_asset", ""))],
                ["OWASP / CWE", _esc(" | ".join(x for x in (f.get("owasp_category"), f.get("cwe")) if x) or "N/A")],
                ["Description", _esc(f.get("description", ""))],
                ["Evidence", Paragraph(_esc(f.get("evidence", "")), s_mono)],
                ["Remediation", _esc(f.get("remediation", ""))],
            ]
            d_tbl = Table(detail_rows, colWidths=[3.4 * cm, 14.0 * cm])
            d_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F8FAFC")),
                        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 8.2),
                        ("GRID", (0, 0), (-1, -1), 0.35, PDF_BORDER),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("PADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )
            story.append(KeepTogether([hdr_tbl, d_tbl, Spacer(1, 5 * mm)]))

    doc.build(story, onFirstPage=_draw_page_chrome, onLaterPages=_draw_page_chrome)
    return output_path


def export_json_report(scan_data: Dict[str, Any], output_path: Optional[Path] = None) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    if output_path is None:
        host_tag = _safe_filename(scan_data.get("hostname", "target"))
        ts_tag = _safe_filename(str(scan_data.get("started_at", ""))[:19])
        output_path = REPORTS_DIR / f"CYBERSCOPE_{host_tag}_{ts_tag}.json"
    output_path.write_text(json.dumps(scan_data, indent=2, ensure_ascii=False), encoding="utf-8")
    return output_path


def export_csv_findings(scan_data: Dict[str, Any], output_path: Optional[Path] = None) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    if output_path is None:
        host_tag = _safe_filename(scan_data.get("hostname", "target"))
        ts_tag = _safe_filename(str(scan_data.get("started_at", ""))[:19])
        output_path = REPORTS_DIR / f"CYBERSCOPE_findings_{host_tag}_{ts_tag}.csv"
    fields = ["finding_id", "severity", "confidence", "title", "category", "module", "owasp_category", "cwe", "affected_asset", "evidence", "remediation"]
    with open(output_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for f in scan_data.get("findings") or []:
            writer.writerow({k: f.get(k, "") for k in fields})
    return output_path


def export_plotly_html_summary(scan_data: Dict[str, Any], output_path: Optional[Path] = None) -> Path:
    """Export an interactive Plotly HTML analytics snapshot for the scan."""
    import plotly.graph_objects as go
    from plotly.subplots import make_subplots

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    if output_path is None:
        host_tag = _safe_filename(scan_data.get("hostname", "target"))
        ts_tag = _safe_filename(str(scan_data.get("started_at", ""))[:19])
        output_path = REPORTS_DIR / f"CYBERSCOPE_analytics_{host_tag}_{ts_tag}.html"

    sb = scan_data.get("score_breakdown") or {}
    sev_counts = sb.get("severity_counts") or {}
    labels = ["Critical", "High", "Medium", "Low", "Informational"]
    values = [int(sev_counts.get(k, 0)) for k in labels]
    bar_colors = [SEV_COLORS_HEX[k] for k in labels]

    fig = make_subplots(
        rows=1,
        cols=2,
        specs=[[{"type": "indicator"}, {"type": "bar"}]],
        subplot_titles=("Security Score", "Findings by Severity"),
    )
    score = int(sb.get("score", 0) or 0)
    fig.add_trace(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": "/100", "font": {"color": "#E2E8F0"}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": "#94A3B8"},
                "bar": {"color": "#22D3EE"},
                "bgcolor": "#0F172A",
                "steps": [
                    {"range": [0, 50], "color": "rgba(220,38,38,0.35)"},
                    {"range": [50, 80], "color": "rgba(217,119,6,0.35)"},
                    {"range": [80, 100], "color": "rgba(22,163,74,0.35)"},
                ],
            },
        ),
        row=1,
        col=1,
    )
    fig.add_trace(
        go.Bar(x=labels, y=values, marker_color=bar_colors, text=values, textposition="outside"),
        row=1,
        col=2,
    )
    fig.update_layout(
        title=f"CYBERSCOPE Interactive Analytics — {scan_data.get('normalized_target', '')}",
        paper_bgcolor="#0B0F17",
        plot_bgcolor="#111827",
        font={"color": "#E2E8F0"},
        height=460,
        showlegend=False,
    )
    fig.write_html(str(output_path), include_plotlyjs="cdn")
    return output_path
