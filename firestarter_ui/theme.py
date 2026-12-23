"""Light and dark themes: Fusion style, a tuned palette and a small stylesheet."""

from __future__ import annotations

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

ACCENT = "#ff6a2b"  # firestarter orange

THEMES = {
    "dark": {
        "window": "#15171c",
        "base": "#1b1e25",
        "alt": "#20242c",
        "text": "#e6e8ee",
        "muted": "#8b92a3",
        "border": "#2c313b",
        "card": "#1f232b",
    },
    "light": {
        "window": "#f4f5f8",
        "base": "#ffffff",
        "alt": "#f6f7fa",
        "text": "#1c1f26",
        "muted": "#6b7285",
        "border": "#dcdfe6",
        "card": "#ffffff",
    },
}


def apply(app: QApplication, name: str) -> None:
    t = THEMES[name]
    app.setStyle("Fusion")
    pal = QPalette()
    pal.setColor(QPalette.Window, QColor(t["window"]))
    pal.setColor(QPalette.WindowText, QColor(t["text"]))
    pal.setColor(QPalette.Base, QColor(t["base"]))
    pal.setColor(QPalette.AlternateBase, QColor(t["alt"]))
    pal.setColor(QPalette.Text, QColor(t["text"]))
    pal.setColor(QPalette.PlaceholderText, QColor(t["muted"]))
    pal.setColor(QPalette.Button, QColor(t["card"]))
    pal.setColor(QPalette.ButtonText, QColor(t["text"]))
    pal.setColor(QPalette.ToolTipBase, QColor(t["card"]))
    pal.setColor(QPalette.ToolTipText, QColor(t["text"]))
    pal.setColor(QPalette.Highlight, QColor(ACCENT))
    pal.setColor(QPalette.HighlightedText, QColor("#ffffff"))
    pal.setColor(QPalette.Link, QColor(ACCENT))
    app.setPalette(pal)
    app.setStyleSheet(
        f"""
        QToolTip {{ border: 1px solid {t["border"]}; padding: 4px; }}
        QLineEdit, QComboBox, QSpinBox {{
            background: {t["base"]}; border: 1px solid {t["border"]};
            border-radius: 6px; padding: 5px 8px; min-height: 18px;
        }}
        QLineEdit:focus, QComboBox:focus {{ border-color: {ACCENT}; }}
        QPushButton, QToolButton {{
            background: {t["card"]}; border: 1px solid {t["border"]};
            border-radius: 6px; padding: 6px 12px;
        }}
        QPushButton:hover, QToolButton:hover {{ border-color: {ACCENT}; }}
        QPushButton:disabled, QToolButton:disabled {{ color: {t["muted"]}; }}
        QPushButton#danger:hover {{ border-color: #e5484d; color: #e5484d; }}
        QLabel#warn {{ color: #f5a524; }}
        QTableView {{
            background: {t["base"]}; alternate-background-color: {t["alt"]};
            border: 1px solid {t["border"]}; border-radius: 8px;
            gridline-color: transparent; selection-background-color: {ACCENT};
        }}
        QTableView::item {{ padding: 3px 6px; }}
        QHeaderView::section {{
            background: {t["window"]}; color: {t["muted"]}; border: none;
            border-bottom: 1px solid {t["border"]}; padding: 6px; font-weight: 600;
        }}
        QPlainTextEdit, QAbstractScrollArea#hex {{
            background: {t["base"]}; border: 1px solid {t["border"]}; border-radius: 8px;
        }}
        QFrame#card {{
            background: {t["card"]}; border: 1px solid {t["border"]}; border-radius: 10px;
        }}
        QLabel#muted {{ color: {t["muted"]}; }}
        QCheckBox {{ spacing: 6px; }}
        QCheckBox:checked {{ color: {ACCENT}; font-weight: 600; }}
        QCheckBox::indicator {{
            width: 14px; height: 14px; border-radius: 3px;
            border: 1px solid {t["muted"]}; background: {t["base"]};
        }}
        QCheckBox::indicator:hover {{ border-color: {ACCENT}; }}
        QCheckBox::indicator:checked {{ background: {ACCENT}; border-color: {ACCENT}; }}
        QCheckBox::indicator:disabled {{ border-color: {t["border"]}; }}
        QLabel#title {{ font-size: 20px; font-weight: 700; }}
        QLabel#badge {{
            background: {t["alt"]}; border: 1px solid {t["border"]};
            border-radius: 9px; padding: 2px 8px; color: {t["muted"]};
        }}
        QProgressBar {{
            background: {t["alt"]}; border: none; border-radius: 3px; max-height: 6px;
        }}
        QProgressBar::chunk {{ background: {ACCENT}; border-radius: 3px; }}
        QTabWidget::pane {{ border: none; }}
        QSplitter::handle {{ background: transparent; }}
        QSplitter::handle:vertical {{
            background: {t["border"]}; margin: 3px 0px; border-radius: 1px;
        }}
        QSplitter::handle:vertical:hover {{ background: {ACCENT}; }}
        QStatusBar {{ color: {t["muted"]}; }}
        QMenuBar {{ background: {t["window"]}; }}
        QScrollBar:vertical {{ background: transparent; width: 12px; }}
        QScrollBar::handle:vertical {{
            background: {t["border"]}; border-radius: 5px; min-height: 30px; margin: 2px;
        }}
        QScrollBar:horizontal {{ background: transparent; height: 12px; }}
        QScrollBar::handle:horizontal {{
            background: {t["border"]}; border-radius: 5px; min-width: 30px; margin: 2px;
        }}
        QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
        """
    )
