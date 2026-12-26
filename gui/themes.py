"""CYBERSCOPE dark cybersecurity design system and QSS stylesheet.

Visual tokens informed by 21ar/open-ui dark surface hierarchies (ref 1601041007)
and disciplined gauge/contrast ergonomics (ref 1170541626).
"""

from __future__ import annotations

PALETTE = {
    "bg_app": "#080B10",
    "bg_sidebar": "#0C1017",
    "bg_topbar": "#0B0F16",
    "bg_card": "#111722",
    "bg_elevated": "#161E2C",
    "bg_input": "#0D131D",
    "bg_console": "#070A0F",
    "border": "#1F2A3C",
    "border_strong": "#2D3D56",
    "text_primary": "#E6EDF7",
    "text_secondary": "#94A6C0",
    "text_muted": "#5E718D",
    "accent": "#2B8CFF",
    "accent_hover": "#4AA0FF",
    "cyan": "#22D3EE",
    "cyan_soft": "rgba(34, 211, 238, 0.14)",
    "accent_soft": "rgba(43, 140, 255, 0.14)",
    "critical": "#EF4444",
    "high": "#F97316",
    "medium": "#EAB308",
    "low": "#38BDF8",
    "info": "#64748B",
    "success": "#22C55E",
    "warning": "#F59E0B",
}

SEVERITY_COLORS = {
    "Critical": PALETTE["critical"],
    "High": PALETTE["high"],
    "Medium": PALETTE["medium"],
    "Low": PALETTE["low"],
    "Informational": PALETTE["info"],
}

FONT_UI = '"Segoe UI", "Inter", system-ui, sans-serif'
FONT_MONO = '"Cascadia Code", "Consolas", "Courier New", monospace'


def build_stylesheet() -> str:
    p = PALETTE
    return f"""
    QMainWindow, QWidget#AppRoot {{
        background-color: {p['bg_app']};
        color: {p['text_primary']};
        font-family: {FONT_UI};
        font-size: 13px;
    }}

    QWidget {{
        color: {p['text_primary']};
        font-family: {FONT_UI};
    }}

    /* ---- Persistent Sidebar ---- */
    QFrame#Sidebar {{
        background-color: {p['bg_sidebar']};
        border-right: 1px solid {p['border']};
    }}

    QPushButton[navItem="true"] {{
        background-color: transparent;
        color: {p['text_secondary']};
        border: none;
        border-left: 3px solid transparent;
        border-radius: 6px;
        padding: 10px 14px;
        text-align: left;
        font-size: 13px;
        font-weight: 500;
    }}
    QPushButton[navItem="true"]:hover {{
        background-color: {p['bg_elevated']};
        color: {p['text_primary']};
    }}
    QPushButton[navItem="true"][active="true"] {{
        background-color: rgba(43, 140, 255, 0.13);
        color: {p['text_primary']};
        border-left: 3px solid {p['cyan']};
        font-weight: 600;
    }}

    /* ---- Persistent Top Command Bar ---- */
    QFrame#TopBar {{
        background-color: {p['bg_topbar']};
        border-bottom: 1px solid {p['border']};
    }}

    /* ---- Cards & Panels ---- */
    QFrame[card="true"] {{
        background-color: {p['bg_card']};
        border: 1px solid {p['border']};
        border-radius: 10px;
    }}
    QFrame[cardElevated="true"] {{
        background-color: {p['bg_elevated']};
        border: 1px solid {p['border']};
        border-radius: 8px;
    }}

    /* ---- Typography Helpers ---- */
    QLabel[role="pageTitle"] {{
        font-size: 20px;
        font-weight: 700;
        color: {p['text_primary']};
        letter-spacing: 0.2px;
    }}
    QLabel[role="pageSubtitle"] {{
        font-size: 12px;
        color: {p['text_secondary']};
    }}
    QLabel[role="sectionTitle"] {{
        font-size: 13px;
        font-weight: 600;
        color: {p['text_primary']};
        letter-spacing: 0.3px;
    }}
    QLabel[role="metricLabel"] {{
        font-size: 11px;
        font-weight: 600;
        color: {p['text_muted']};
        letter-spacing: 0.8px;
    }}
    QLabel[role="metricValue"] {{
        font-size: 26px;
        font-weight: 700;
        color: {p['text_primary']};
    }}
    QLabel[role="badge"] {{
        padding: 3px 9px;
        border-radius: 10px;
        font-size: 11px;
        font-weight: 600;
        background-color: {p['bg_elevated']};
        border: 1px solid {p['border_strong']};
        color: {p['text_secondary']};
    }}

    /* ---- Inputs ---- */
    QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QDoubleSpinBox, QComboBox {{
        background-color: {p['bg_input']};
        border: 1px solid {p['border']};
        border-radius: 7px;
        padding: 7px 11px;
        color: {p['text_primary']};
        selection-background-color: {p['accent']};
    }}
    QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus,
    QSpinBox:focus, QDoubleSpinBox:focus, QComboBox:focus {{
        border: 1px solid {p['cyan']};
    }}
    QComboBox::drop-down {{
        border: none;
        width: 24px;
    }}
    QComboBox QAbstractItemView {{
        background-color: {p['bg_elevated']};
        border: 1px solid {p['border_strong']};
        selection-background-color: {p['accent']};
        color: {p['text_primary']};
        outline: none;
    }}

    /* ---- Buttons ---- */
    QPushButton {{
        background-color: {p['bg_elevated']};
        border: 1px solid {p['border_strong']};
        border-radius: 7px;
        padding: 7px 14px;
        color: {p['text_primary']};
        font-weight: 500;
    }}
    QPushButton:hover {{
        background-color: #1D283B;
        border-color: {p['accent']};
    }}
    QPushButton:disabled {{
        background-color: #0F151F;
        color: {p['text_muted']};
        border-color: {p['border']};
    }}
    QPushButton[variant="primary"] {{
        background-color: {p['accent']};
        border: 1px solid {p['accent']};
        color: #FFFFFF;
        font-weight: 600;
    }}
    QPushButton[variant="primary"]:hover {{
        background-color: {p['accent_hover']};
        border-color: {p['cyan']};
    }}
    QPushButton[variant="primary"]:disabled {{
        background-color: #1B3B63;
        border-color: #1B3B63;
        color: #7DA4D4;
    }}
    QPushButton[variant="danger"] {{
        background-color: rgba(239, 68, 68, 0.16);
        border: 1px solid {p['critical']};
        color: #FCA5A5;
        font-weight: 600;
    }}
    QPushButton[variant="danger"]:hover {{
        background-color: rgba(239, 68, 68, 0.28);
    }}
    QPushButton[variant="ghost"] {{
        background-color: transparent;
        border: 1px solid {p['border']};
        color: {p['text_secondary']};
    }}
    QPushButton[variant="ghost"]:hover {{
        color: {p['text_primary']};
        border-color: {p['cyan']};
    }}

    /* ---- Progress Bar ---- */
    QProgressBar {{
        background-color: {p['bg_input']};
        border: 1px solid {p['border']};
        border-radius: 5px;
        height: 8px;
        text-align: center;
        color: transparent;
    }}
    QProgressBar::chunk {{
        background-color: qlineargradient(
            x1:0, y1:0, x2:1, y2:0,
            stop:0 {p['accent']},
            stop:1 {p['cyan']}
        );
        border-radius: 4px;
    }}

    /* ---- Tables ---- */
    QTableWidget, QTreeWidget {{
        background-color: {p['bg_card']};
        alternate-background-color: #0E141E;
        border: 1px solid {p['border']};
        border-radius: 8px;
        gridline-color: #182231;
        selection-background-color: rgba(43, 140, 255, 0.24);
        selection-color: {p['text_primary']};
        outline: none;
    }}
    QTableWidget::item, QTreeWidget::item {{
        padding: 6px 8px;
        border-bottom: 1px solid #161F2D;
    }}
    QHeaderView::section {{
        background-color: {p['bg_elevated']};
        color: {p['text_secondary']};
        border: none;
        border-bottom: 1px solid {p['border_strong']};
        padding: 7px 9px;
        font-size: 11px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.4px;
    }}

    /* ---- Tabs ---- */
    QTabWidget::pane {{
        border: 1px solid {p['border']};
        border-radius: 8px;
        background-color: {p['bg_card']};
    }}
    QTabBar::tab {{
        background-color: {p['bg_sidebar']};
        color: {p['text_secondary']};
        border: 1px solid {p['border']};
        border-bottom: none;
        padding: 7px 14px;
        margin-right: 4px;
        border-top-left-radius: 6px;
        border-top-right-radius: 6px;
        font-weight: 500;
    }}
    QTabBar::tab:selected {{
        background-color: {p['bg_card']};
        color: {p['cyan']};
        border-bottom: 2px solid {p['cyan']};
        font-weight: 600;
    }}

    /* ---- Console ---- */
    QPlainTextEdit#LogConsole {{
        background-color: {p['bg_console']};
        border: 1px solid {p['border']};
        border-radius: 8px;
        font-family: {FONT_MONO};
        font-size: 11.5px;
        color: #B8CAE0;
        padding: 6px;
    }}

    /* ---- Checkboxes ---- */
    QCheckBox {{
        spacing: 8px;
        color: {p['text_primary']};
    }}
    QCheckBox::indicator {{
        width: 16px;
        height: 16px;
        border: 1px solid {p['border_strong']};
        border-radius: 4px;
        background-color: {p['bg_input']};
    }}
    QCheckBox::indicator:checked {{
        background-color: {p['accent']};
        border-color: {p['cyan']};
    }}

    /* ---- Scrollbars & ScrollArea Viewport ---- */
    QScrollArea, QScrollArea > QWidget > QWidget {{
        border: none;
        background-color: {p['bg_app']};
    }}
    QWidget[scrollPage="true"] {{
        background-color: {p['bg_app']};
    }}
    QScrollBar:vertical {{
        background: transparent;
        width: 8px;
        margin: 0px;
    }}
    QScrollBar::handle:vertical {{
        background: #233044;
        min-height: 28px;
        border-radius: 4px;
    }}
    QScrollBar::handle:vertical:hover {{
        background: #354A69;
    }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}
    QScrollBar:horizontal {{
        background: transparent;
        height: 8px;
    }}
    QScrollBar::handle:horizontal {{
        background: #233044;
        min-width: 28px;
        border-radius: 4px;
    }}
    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
        width: 0px;
    }}

    /* ---- Dialogs & Splitters ---- */
    QDialog {{
        background-color: {p['bg_card']};
        border: 1px solid {p['border_strong']};
    }}
    QSplitter::handle {{
        background-color: {p['border']};
    }}
    QToolTip {{
        background-color: {p['bg_elevated']};
        color: {p['text_primary']};
        border: 1px solid {p['cyan']};
        padding: 4px 8px;
    }}
    """
