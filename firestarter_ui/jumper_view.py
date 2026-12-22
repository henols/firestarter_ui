"""The shield jumpers: the headers of the programmer's revision, set for the selected chip.

The data is ``firestarter.api.jumper_settings``. This module only draws it: each header with its
pins, the jumper where the chip needs one, and the instruction under it. With no chip the pins
are empty.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import QPointF, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import QHBoxLayout, QLabel, QVBoxLayout, QWidget

from firestarter_ui.pin_layout import _colors

if TYPE_CHECKING:  # the package is imported when the first drawing is made
    from firestarter.api import Header, JumperSettings

PITCH = 20  # pixels between two pins
RADIUS = 5  # pin radius
NOTE_COLOR = "#e5a50a"


class HeaderDrawing(QWidget):
    """One header: its pins, their labels and the jumper, as it sits on the board."""

    def __init__(self, header: Header) -> None:
        super().__init__()
        from firestarter.api import HeaderShape

        self.header = header
        self.column = header.shape is HeaderShape.COLUMN
        self.pair = header.shape is HeaderShape.PAIR
        self.setFont(QFont(self.font().family(), 8))
        fm = self.fontMetrics()
        self._label_w = max((fm.horizontalAdvance(p.label) for p in header.pins), default=0) + 6
        self.setFixedSize(self.sizeHint())

    def sizeHint(self) -> QSize:  # noqa: N802
        pad = RADIUS + 2
        if self.column:
            return QSize(self._label_w + 2 * pad, 2 * PITCH + 2 * pad)
        if self.pair:
            return QSize(PITCH + 2 * pad, 2 * pad)
        return QSize(PITCH + 2 * pad + self._label_w + 4, PITCH + 2 * pad)

    def centers(self) -> dict[str, QPointF]:
        """The center of each pin, by pin name."""
        pad = RADIUS + 2
        pins = self.header.pins
        if self.column:
            x = self._label_w + pad
            return {p.name: QPointF(x, pad + i * PITCH) for i, p in enumerate(pins)}
        if self.pair:
            return {p.name: QPointF(pad + i * PITCH, pad) for i, p in enumerate(pins)}
        common, edge, zif = (
            pins  # the common pad, the board-edge pole left of it, the ZIF pole below
        )
        return {
            common.name: QPointF(pad + PITCH, pad),
            edge.name: QPointF(pad, pad),
            zif.name: QPointF(pad + PITCH, pad + PITCH),
        }

    def paintEvent(self, _event) -> None:  # noqa: N802
        c = _colors(self)
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        centers = self.centers()
        h = self.header
        for pin in h.pins:
            at = centers[pin.name]
            p.setPen(QPen(c["muted"], 1.5))
            p.setBrush(c["body"])
            if pin.square:
                p.drawRect(QRectF(at.x() - RADIUS, at.y() - RADIUS, 2 * RADIUS, 2 * RADIUS))
            else:
                p.drawEllipse(at, RADIUS, RADIUS)
            if not pin.label:
                continue
            p.setPen(c["text"] if pin.name in (h.bridge, h.common) else c["muted"])
            if self.column:
                box = QRectF(0, at.y() - PITCH / 2, self._label_w - 6, PITCH)
                p.drawText(box, Qt.AlignRight | Qt.AlignVCenter, pin.label)
            else:  # CORNER: the labels go right of the common pad and of the ZIF pole
                row = centers[h.common if pin.name != h.pins[2].name else pin.name]
                x = centers[h.common].x() + RADIUS + 6
                box = QRectF(x, row.y() - PITCH / 2, self.width() - x, PITCH)
                p.drawText(box, Qt.AlignLeft | Qt.AlignVCenter, pin.label)
        if h.bridge is not None:
            a, b = centers[h.common], centers[h.bridge]
            m = RADIUS + 3
            cap = QRectF(
                min(a.x(), b.x()) - m,
                min(a.y(), b.y()) - m,
                abs(a.x() - b.x()) + 2 * m,
                abs(a.y() - b.y()) + 2 * m,
            )
            accent = QColor(c["accent"])
            accent.setAlpha(230)
            p.setPen(Qt.NoPen)
            p.setBrush(accent)
            p.drawRoundedRect(cap, 4, 4)
        p.end()


class JumperView(QWidget):
    """All headers of one revision family, side by side, with a caption and the notes.

    Hidden when there are no settings (no programmer, or a revision with no known family).
    """

    def __init__(self) -> None:
        super().__init__()
        self.settings: JumperSettings | None = None
        self.drawings: list[HeaderDrawing] = []
        self._lay = QVBoxLayout(self)
        self._lay.setContentsMargins(0, 0, 0, 0)
        self._lay.setSpacing(4)
        self.setVisible(False)

    def set_settings(self, settings: JumperSettings | None) -> None:
        self.settings = settings
        self._clear()
        self.setVisible(settings is not None)
        if settings is None:
            return
        caption = QLabel(f"Shield jumpers · Rev {settings.family}")
        caption.setObjectName("muted")
        self._lay.addWidget(caption)
        row = QHBoxLayout()
        row.setSpacing(18)
        for header in settings.headers:
            col = QVBoxLayout()
            col.setSpacing(3)
            name = QLabel(f"<b>{header.name}</b>")
            col.addWidget(name)
            drawing = HeaderDrawing(header)
            drawing.setToolTip(header.instruction or "No chip selected")
            self.drawings.append(drawing)
            col.addWidget(drawing, 0, Qt.AlignLeft)
            if header.instruction:
                text = QLabel(header.instruction)
                text.setObjectName("muted")
                col.addWidget(text)
            col.addStretch(1)
            row.addLayout(col)
        row.addStretch(1)
        self._lay.addLayout(row)
        for note in settings.notes:
            label = QLabel(note)
            label.setWordWrap(True)
            label.setStyleSheet(f"color: {NOTE_COLOR};")
            self._lay.addWidget(label)

    def instructions(self) -> list[str]:
        """The instruction of each header, in board order (for tests and the log)."""
        return [h.instruction for h in self.settings.headers] if self.settings else []

    def _clear(self) -> None:
        self.drawings = []
        while self._lay.count():
            item = self._lay.takeAt(0)
            _drop(item)


def _drop(item) -> None:
    widget, lay = item.widget(), item.layout()
    if widget is not None:
        widget.setParent(None)
        widget.deleteLater()
    elif lay is not None:
        while lay.count():
            _drop(lay.takeAt(0))
