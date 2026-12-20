"""Pin layout: the drawn DIP package of a chip, and the Pin layout window."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QPointF, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import QDialog, QDialogButtonBox, QLabel, QVBoxLayout, QWidget

from firestarter_ui.dialogs import no_min_max

from .chips import Chip
from .eprom_info_data import get_eprom_info, pinout_model
from .theme import ACCENT

PIN_ROW = 18  # pixels per pin row in the compact drawing (search window, Pin layout window)

_POWER = {"VCC", "GND", "VSS", "VDD"}

_db: Any = None


def chip_pinout(chip: Chip) -> dict | None:
    """Return the DIP drawing model for ``chip``, or None if the database has no layout."""
    global _db
    from firestarter.database import EpromDatabase

    if _db is None:
        _db = EpromDatabase()
    info = get_eprom_info(_db, chip.cli_name)
    return pinout_model(info) if info else None


def _colors(widget: QWidget) -> dict[str, QColor]:
    p = widget.palette()
    return {
        "text": p.windowText().color(),
        "muted": p.placeholderText().color(),
        "body": p.alternateBase().color(),
        "line": p.mid().color(),
        "accent": QColor(ACCENT),
    }


class PinoutWidget(QWidget):
    ROW = 26

    def __init__(self, model: dict, row: int = ROW, title: bool = True) -> None:
        super().__init__()
        self.model = model
        self.row = row
        self.show_title = title
        self.top = 40 if title else 16
        rows = len(model["left"])
        self.setMinimumSize(QSize(360, self.top + 20 + rows * row))

    def paintEvent(self, _event) -> None:  # noqa: N802
        c = _colors(self)
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        m = self.model
        rows = len(m["left"])
        w = self.width()
        body_w = 110
        x0 = (w - body_w) / 2
        top = self.top
        row = self.row
        h = min(20, row)
        body = QRectF(x0, top, body_w, rows * row + 8)
        if self.show_title:
            p.setFont(QFont(self.font().family(), 10, QFont.Bold))
            p.setPen(c["text"])
            p.drawText(QRectF(0, 4, w, 20), Qt.AlignCenter, m["title"])
        p.setPen(QPen(c["line"], 2))
        p.setBrush(c["body"])
        p.drawRoundedRect(body, 6, 6)
        p.setBrush(c["line"])
        p.drawChord(QRectF(x0 + body_w / 2 - 10, top - 10, 20, 20), 180 * 16, 180 * 16)
        p.setFont(QFont(self.font().family(), 9 if row >= 20 else 8))
        for i in range(rows):
            y = top + 4 + i * row
            for side, pins in ((0, m["left"]), (1, m["right"])):
                num, name = pins[i]
                special = name.upper() in _POWER
                hot = "VPP" in name.upper()
                color = (
                    c["accent"] if hot else (c["muted"] if special or name == "NC" else c["text"])
                )
                px = x0 - 18 if side == 0 else x0 + body_w
                p.setPen(QPen(c["line"], 2))
                p.drawLine(QPointF(px, y + h / 2), QPointF(px + 18, y + h / 2))
                p.setPen(c["text"])
                p.drawText(
                    QRectF(x0 + (4 if side == 0 else body_w - 28), y, 24, h),
                    Qt.AlignCenter,
                    str(num),
                )
                p.setPen(color)
                if side == 0:
                    p.drawText(QRectF(0, y, x0 - 24, h), Qt.AlignRight | Qt.AlignVCenter, name)
                else:
                    p.drawText(
                        QRectF(x0 + body_w + 24, y, w - x0 - body_w - 24, h),
                        Qt.AlignLeft | Qt.AlignVCenter,
                        name,
                    )


class PinLayoutDialog(QDialog):
    """The chip name and its drawn package: the same drawing as in the search window."""

    def __init__(self, name: str, model: dict, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        no_min_max(self)
        self.setWindowTitle(f"Pin layout — {name}")
        lay = QVBoxLayout(self)
        self.title = QLabel(name)
        self.title.setObjectName("title")
        lay.addWidget(self.title)
        self.pinout = PinoutWidget(model, row=PIN_ROW, title=False)
        lay.addWidget(self.pinout)
        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        buttons.rejected.connect(self.reject)
        lay.addWidget(buttons)
        lay.setSizeConstraint(QVBoxLayout.SetFixedSize)


def show_pin_layout(chip: Chip, parent: QWidget | None = None) -> PinLayoutDialog | None:
    """Open the Pin layout window for ``chip``; None if the database has no layout."""
    model = chip_pinout(chip)
    if model is None:
        return None
    dlg = PinLayoutDialog(chip.part, model, parent)
    dlg.open()
    return dlg
