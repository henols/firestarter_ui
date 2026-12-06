"""EPROM info dialog: specs table, drawn package pinout and drawn RURP jumper settings."""

from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QGridLayout,
    QLabel,
    QScrollArea,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from .eprom_info_data import (
    BOTTOM,
    REV01_HEADERS,
    TOP,
    get_eprom_info,
    info_rows,
    jumper_models,
    pinout_model,
)
from .theme import ACCENT

_POWER = {"VCC", "GND", "VSS", "VDD"}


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

    def __init__(self, model: dict) -> None:
        super().__init__()
        self.model = model
        rows = len(model["left"])
        self.setMinimumSize(QSize(360, 60 + rows * self.ROW))

    def paintEvent(self, _event) -> None:  # noqa: N802
        c = _colors(self)
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        m = self.model
        rows = len(m["left"])
        w = self.width()
        body_w = 110
        x0 = (w - body_w) / 2
        top = 40
        body = QRectF(x0, top, body_w, rows * self.ROW + 8)
        p.setFont(QFont(self.font().family(), 10, QFont.Bold))
        p.setPen(c["text"])
        p.drawText(QRectF(0, 4, w, 20), Qt.AlignCenter, m["title"])
        p.setPen(QPen(c["line"], 2))
        p.setBrush(c["body"])
        p.drawRoundedRect(body, 6, 6)
        p.setBrush(c["line"])
        p.drawChord(QRectF(x0 + body_w / 2 - 10, top - 10, 20, 20), 180 * 16, 180 * 16)
        p.setFont(QFont(self.font().family(), 9))
        for i in range(rows):
            y = top + 4 + i * self.ROW
            for side, pins in ((0, m["left"]), (1, m["right"])):
                num, name = pins[i]
                special = name.upper() in _POWER
                hot = "VPP" in name.upper()
                color = (
                    c["accent"] if hot else (c["muted"] if special or name == "NC" else c["text"])
                )
                px = x0 - 18 if side == 0 else x0 + body_w
                p.setPen(QPen(c["line"], 2))
                p.drawLine(QPointF(px, y + 10), QPointF(px + 18, y + 10))
                p.setPen(c["text"])
                p.drawText(
                    QRectF(x0 + (4 if side == 0 else body_w - 28), y, 24, 20),
                    Qt.AlignCenter,
                    str(num),
                )
                p.setPen(color)
                if side == 0:
                    p.drawText(QRectF(0, y, x0 - 24, 20), Qt.AlignRight | Qt.AlignVCenter, name)
                else:
                    p.drawText(
                        QRectF(x0 + body_w + 24, y, w - x0 - body_w - 24, 20),
                        Qt.AlignLeft | Qt.AlignVCenter,
                        name,
                    )


class JumperWidget(QWidget):
    """One revision block: each jumper drawn as a header with the fitted position marked."""

    COL = 130

    def __init__(self, block: dict) -> None:
        super().__init__()
        self.block = block
        self.setMinimumSize(QSize(max(1, len(block["jumpers"])) * self.COL + 20, 150))

    def _pin_labels(self, j: dict) -> tuple[str, str, str]:
        for key, _name, labels in REV01_HEADERS:
            if key == j["key"]:
                return labels
        return ("", "", "")

    def paintEvent(self, _event) -> None:  # noqa: N802
        c = _colors(self)
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        for n, j in enumerate(self.block["jumpers"]):
            cx = 10 + n * self.COL + self.COL / 2
            p.setFont(QFont(self.font().family(), 10, QFont.Bold))
            p.setPen(c["text"])
            p.drawText(QRectF(cx - 60, 4, 120, 20), Qt.AlignCenter, j["name"])
            three = "labels" in j or j["position"] in ("pole28", "pole24")
            ys = [40, 70, 100] if three else [55, 85]
            pos = j["position"]
            fitted = {
                TOP: (0, 1),
                BOTTOM: (1, 2),
                "pole28": (0, 1),
                "pole24": (1, 2),
                "closed": (0, 1),
            }.get(pos)
            if fitted:
                p.setPen(QPen(c["accent"], 10, Qt.SolidLine, Qt.RoundCap))
                p.drawLine(QPointF(cx, ys[fitted[0]]), QPointF(cx, ys[fitted[1]]))
            labels = self._pin_labels(j) if "labels" in j else ("", "", "")
            p.setFont(QFont(self.font().family(), 8))
            for i, y in enumerate(ys):
                p.setPen(QPen(c["line"], 2))
                p.setBrush(c["body"])
                p.drawEllipse(QPointF(cx, y), 6, 6)
                if three and labels[i]:
                    p.setPen(c["muted"])
                    p.drawText(QRectF(cx + 12, y - 9, 40, 18), Qt.AlignVCenter, labels[i])
            if not fitted:
                p.setPen(c["muted"])
                p.drawText(QRectF(cx - 60, ys[-1] + 12, 120, 18), Qt.AlignCenter, "no jumper")


def _jumper_tab(block: dict) -> QWidget:
    page = QWidget()
    lay = QVBoxLayout(page)
    lay.addWidget(JumperWidget(block))
    for j in block["jumpers"]:
        text = f"{j['name']}: {j['selected_label']}"
        if j["instruction"]:
            text += f" — {j['instruction']}"
        lab = QLabel(text)
        lab.setWordWrap(True)
        lay.addWidget(lab)
    for note in block["notes"]:
        lab = QLabel(note)
        lab.setWordWrap(True)
        lab.setEnabled(False)
        lay.addWidget(lab)
    lay.addStretch(1)
    return page


class EpromInfoDialog(QDialog):
    def __init__(self, info: dict, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"Chip info — {info.get('name', '')}")
        self.resize(760, 640)
        outer = QVBoxLayout(self)
        grid = QGridLayout()
        for r, (label, value) in enumerate(info_rows(info)):
            k = QLabel(label)
            k.setEnabled(False)
            v = QLabel(value)
            v.setTextInteractionFlags(Qt.TextSelectableByMouse)
            v.setWordWrap(True)
            grid.addWidget(k, r, 0, Qt.AlignTop)
            grid.addWidget(v, r, 1)
        grid.setColumnStretch(1, 1)
        outer.addLayout(grid)
        tabs = QTabWidget()
        model = pinout_model(info)
        if model:
            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            scroll.setWidget(PinoutWidget(model))
            tabs.addTab(scroll, "Package")
        for block in jumper_models(info):
            tabs.addTab(_jumper_tab(block), f"Jumpers, rev {block['revision'].replace('&', '&&')}")
        outer.addWidget(tabs, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        buttons.rejected.connect(self.reject)
        outer.addWidget(buttons)


def show_eprom_info(db, name: str, parent: QWidget | None = None) -> EpromInfoDialog | None:
    info = get_eprom_info(db, name)
    if info is None:
        return None
    dlg = EpromInfoDialog(info, parent)
    dlg.open()
    return dlg
