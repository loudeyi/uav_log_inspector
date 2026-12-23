"""精简亮色 / 深色主题与 QSS 样式（兼容 Qt 5.12.8 / PyQt5 5.14.1）。"""

from __future__ import annotations

from typing import Dict

from PyQt5.QtGui import QColor


LIGHT_PALETTE: Dict[str, str] = {
    "bg_window": "#eef2f7",
    "bg_surface": "#ffffff",
    "bg_toolbar": "#f8fafc",
    "bg_subtle": "#f1f5f9",
    "bg_alt_row": "#f8fafd",
    "bg_hover": "#e8effd",
    "bg_selected": "#dbeafe",
    "border": "#dce4ef",
    "border_strong": "#c4d0e0",
    "text_primary": "#0f172a",
    "text_secondary": "#475569",
    "text_muted": "#94a3b8",
    "accent": "#2563eb",
    "accent_hover": "#1d4ed8",
    "accent_soft": "#e0ebff",
    "accent_border": "#93c5fd",
    "critical_fg": "#991b1b",
    "critical_bg": "#ffe4e6",
    "high_fg": "#b91c1c",
    "high_bg": "#fef2f2",
    "medium_fg": "#b45309",
    "medium_bg": "#fffbeb",
    "ok_fg": "#15803d",
    "ok_bg": "#dcfce7",
    "match_bg": "#fde047",
    "match_fg": "#0f172a",
}

DARK_PALETTE: Dict[str, str] = {
    "bg_window": "#0f172a",
    "bg_surface": "#162032",
    "bg_toolbar": "#131c2e",
    "bg_subtle": "#1e293b",
    "bg_alt_row": "#131d2d",
    "bg_hover": "#24344d",
    "bg_selected": "#1e3a5f",
    "border": "#293548",
    "border_strong": "#3b4c66",
    "text_primary": "#e2e8f0",
    "text_secondary": "#94a3b8",
    "text_muted": "#64748b",
    "accent": "#3b82f6",
    "accent_hover": "#2563eb",
    "accent_soft": "#172b4d",
    "accent_border": "#3b82f6",
    "critical_fg": "#fecdd3",
    "critical_bg": "#581623",
    "high_fg": "#fca5a5",
    "high_bg": "#3b171e",
    "medium_fg": "#fde68a",
    "medium_bg": "#3b280e",
    "ok_fg": "#86efac",
    "ok_bg": "#14532d",
    "match_bg": "#eab308",
    "match_fg": "#0f172a",
}


def get_palette(theme: str = "light") -> Dict[str, str]:
    return DARK_PALETTE if theme == "dark" else LIGHT_PALETTE


def severity_colors(severity: str, theme: str = "light") -> Dict[str, QColor]:
    p = get_palette(theme)
    s = (severity or "").lower()
    if s == "critical":
        return {"fg": QColor(p["critical_fg"]), "bg": QColor(p["critical_bg"])}
    if s in ("high", "error", "fatal"):
        return {"fg": QColor(p["high_fg"]), "bg": QColor(p["high_bg"])}
    if s in ("medium", "warn", "warning"):
        return {"fg": QColor(p["medium_fg"]), "bg": QColor(p["medium_bg"])}
    return {"fg": QColor(p["text_secondary"]), "bg": QColor(p["bg_subtle"])}


def build_qss(theme: str = "light") -> str:
    p = get_palette(theme)
    return f"""
QMainWindow, QDialog {{ background-color: {p["bg_window"]}; color: {p["text_primary"]}; }}
QWidget {{ color: {p["text_primary"]}; font-size: 12px; }}
QFrame#topBar {{ background-color: {p["bg_toolbar"]}; border-bottom: 1px solid {p["border_strong"]}; }}
QFrame#subBar {{ background-color: {p["bg_subtle"]}; border-bottom: 1px solid {p["border"]}; }}
QFrame#dropCard {{ background-color: {p["bg_surface"]}; border: 2px dashed {p["accent_border"]}; border-radius: 12px; }}
QStatusBar {{ background-color: {p["bg_toolbar"]}; border-top: 1px solid {p["border"]}; color: {p["text_secondary"]}; }}
QSplitter::handle {{ background-color: {p["border"]}; }}
QSplitter::handle:hover {{ background-color: {p["accent_border"]}; }}
QSplitter::handle:horizontal {{ width: 4px; }}
QSplitter::handle:vertical {{ height: 4px; }}
QTreeWidget, QTableView, QTableWidget, QTextEdit {{
    background-color: {p["bg_surface"]};
    alternate-background-color: {p["bg_alt_row"]};
    border: 1px solid {p["border"]};
    border-radius: 6px;
    selection-background-color: {p["bg_selected"]};
    selection-color: {p["text_primary"]};
    color: {p["text_primary"]};
    gridline-color: {p["border"]};
}}
QHeaderView::section {{
    background-color: {p["bg_subtle"]};
    border: none;
    border-right: 1px solid {p["border"]};
    border-bottom: 1px solid {p["border_strong"]};
    padding: 4px 6px;
    font-weight: 600;
    color: {p["text_secondary"]};
}}
QLineEdit, QComboBox {{
    background-color: {p["bg_surface"]};
    border: 1px solid {p["border_strong"]};
    border-radius: 5px;
    padding: 3px 7px;
    min-height: 20px;
    color: {p["text_primary"]};
}}
QLineEdit:focus, QComboBox:focus {{ border-color: {p["accent"]}; }}
QPushButton, QToolButton {{
    background-color: {p["bg_surface"]};
    border: 1px solid {p["border_strong"]};
    border-radius: 5px;
    padding: 3px 9px;
    color: {p["text_primary"]};
}}
QPushButton:hover, QToolButton:hover {{ background-color: {p["bg_hover"]}; border-color: {p["accent"]}; }}
QPushButton:checked {{
    background-color: {p["accent_soft"]};
    border-color: {p["accent"]};
    color: {p["accent"]};
    font-weight: 600;
}}
QPushButton#primaryBtn {{
    background-color: {p["accent"]};
    color: #ffffff;
    border: 1px solid {p["accent_hover"]};
    font-weight: 600;
}}
QPushButton#primaryBtn:hover {{ background-color: {p["accent_hover"]}; }}
QPushButton#searchBtn {{
    background-color: {p["accent_soft"]};
    color: {p["accent"]};
    border: 1px solid {p["accent_border"]};
    font-weight: 600;
}}
QPushButton#searchBtn:hover {{ background-color: {p["bg_selected"]}; }}
QPushButton#segBtn {{
    border-radius: 5px;
    padding: 3px 10px;
    font-weight: 600;
}}
QLabel#cachePill {{
    background-color: {p["bg_subtle"]};
    border: 1px solid {p["border"]};
    border-radius: 5px;
    padding: 2px 7px;
    font-size: 11px;
    color: {p["text_secondary"]};
}}
QProgressBar {{
    border: 1px solid {p["border"]};
    border-radius: 4px;
    background-color: {p["bg_subtle"]};
    text-align: center;
    height: 14px;
    font-size: 10px;
}}
QProgressBar::chunk {{ background-color: {p["accent"]}; border-radius: 3px; }}
QScrollBar:vertical {{ background: transparent; width: 9px; }}
QScrollBar::handle:vertical {{ background: {p["border_strong"]}; min-height: 24px; border-radius: 4px; }}
QScrollBar:horizontal {{ background: transparent; height: 9px; }}
QScrollBar::handle:horizontal {{ background: {p["border_strong"]}; min-width: 24px; border-radius: 4px; }}
"""
