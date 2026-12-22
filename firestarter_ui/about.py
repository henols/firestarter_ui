"""The About dialog: the versions of the UI, the package, Python and Qt, and the project links.

Copy puts the same facts on the clipboard as plain text, for a bug report.
"""

from __future__ import annotations

import platform

from PySide6.QtCore import Qt, QTimer, qVersion
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from firestarter_ui import dialogs, firmware_check

PROJECT_URL = "https://github.com/henols/firestarter"
LINKS = (
    ("Project", PROJECT_URL),
    ("Documentation", f"{PROJECT_URL}/wiki"),
    ("Issues", f"{PROJECT_URL}/issues"),
)
DEV_VERSION = "development checkout"
COPIED_MS = 1500  # how long Copy says "Copied"


def facts() -> list[tuple[str, str]]:
    """What the dialog shows and Copy copies."""
    import firestarter
    import PySide6

    out = [
        ("Firestarter UI", firmware_check.ui_version() or DEV_VERSION),
        ("Firestarter", firestarter.__version__),
        (
            "Firmware offered",
            "stable and beta" if firmware_check.betas_allowed() else "stable only",
        ),
    ]
    out += [
        ("Python", platform.python_version()),
        ("Qt", f"{qVersion()} (PySide6 {PySide6.__version__})"),
        ("System", platform.platform(terse=True)),
    ]
    return out


def text() -> str:
    """The facts as plain text, one per line."""
    return "\n".join(f"{k}: {v}" for k, v in facts())


class AboutDialog(QDialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        dialogs.no_min_max(self)
        self.setWindowTitle("About Firestarter")
        lay = QVBoxLayout(self)
        lay.setSpacing(10)

        title = QLabel("Firestarter")
        font = title.font()
        font.setPointSizeF(font.pointSizeF() * 1.6)
        font.setBold(True)
        title.setFont(font)
        lay.addWidget(title)
        lay.addWidget(QLabel("Desktop UI for the Firestarter EPROM, Flash and SRAM programmer."))

        form = QFormLayout()
        self.values: dict[str, QLabel] = {}
        for key, value in facts():
            label = QLabel(value)
            label.setTextFormat(Qt.PlainText)
            label.setTextInteractionFlags(Qt.TextSelectableByMouse)
            self.values[key] = label
            form.addRow(key, label)
        lay.addLayout(form)

        self.links = QLabel(" · ".join(f'<a href="{url}">{name}</a>' for name, url in LINKS))
        self.links.setTextFormat(Qt.RichText)
        self.links.setOpenExternalLinks(True)
        lay.addWidget(self.links)
        lay.addWidget(QLabel("MIT License"))

        buttons = QHBoxLayout()
        buttons.addStretch()
        self.copy = QPushButton("Copy")
        self.copy.setToolTip("Copy the versions, for a bug report")
        self.copy.clicked.connect(self._copy)
        close = QPushButton("Close")
        close.setDefault(True)
        close.clicked.connect(self.accept)
        buttons.addWidget(self.copy)
        buttons.addWidget(close)
        lay.addLayout(buttons)

    def _copy(self) -> None:
        QGuiApplication.clipboard().setText(text())
        self.copy.setText("Copied")
        # The button is the context: the call is dropped when the dialog is deleted first.
        QTimer.singleShot(COPIED_MS, self.copy, lambda: self.copy.setText("Copy"))
