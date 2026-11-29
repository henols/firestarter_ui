"""Hex viewer: a virtualised, painted view that stays fast on multi-MiB images."""

from __future__ import annotations

from PySide6.QtCore import QRect, Qt, Signal
from PySide6.QtGui import (
    QColor,
    QFontDatabase,
    QGuiApplication,
    QKeyEvent,
    QMouseEvent,
    QPainter,
    QPalette,
)
from PySide6.QtWidgets import QAbstractScrollArea

BYTES_PER_ROW = 16
GROUP = 8  # extra gap after this many bytes


def printable(b: int) -> str:
    return chr(b) if 0x20 <= b < 0x7F else "."


class HexView(QAbstractScrollArea):
    cursor_changed = Signal(int, int)  # offset, selection length (-1 when no data)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._data = b""
        self._other: bytes | None = None
        self._base = 0
        self._anchor = 0
        self._cursor = 0
        self.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        self.setFocusPolicy(Qt.StrongFocus)
        self.viewport().setCursor(Qt.IBeamCursor)
        self._measure()

    # ---- data ---------------------------------------------------------
    def set_data(self, data: bytes, base_address: int = 0) -> None:
        self._data = bytes(data)
        self._base = base_address
        self._anchor = self._cursor = 0
        self._update_scrollbar()
        self.verticalScrollBar().setValue(0)
        self.viewport().update()
        self._emit()

    def data(self) -> bytes:
        return self._data

    def set_compare(self, other: bytes | None) -> None:
        self._other = other
        self.viewport().update()

    def has_compare(self) -> bool:
        return self._other is not None

    def diff_offsets(self) -> list[int]:
        """Offsets where the two buffers differ (a length mismatch counts as a diff)."""
        if self._other is None:
            return []
        a, b = self._data, self._other
        n = min(len(a), len(b))
        out = [i for i in range(n) if a[i] != b[i]]
        out.extend(range(n, max(len(a), len(b))))
        return out

    def selection(self) -> tuple[int, int]:
        lo, hi = sorted((self._anchor, self._cursor))
        return lo, hi

    def selected_bytes(self) -> bytes:
        lo, hi = self.selection()
        return self._data[lo : hi + 1]

    # ---- navigation ---------------------------------------------------
    def goto(self, offset: int) -> None:
        if not self._data:
            return
        offset = max(0, min(offset, len(self._data) - 1))
        self._anchor = self._cursor = offset
        self._ensure_visible(offset)
        self.viewport().update()
        self._emit()

    def select_range(self, start: int, end: int) -> None:
        self._anchor, self._cursor = start, end
        self._ensure_visible(start)
        self.viewport().update()
        self._emit()

    def find(self, needle: bytes, forward: bool = True) -> bool:
        if not needle or not self._data:
            return False
        lo, hi = self.selection()
        if forward:
            pos = self._data.find(needle, hi + 1)
            if pos < 0:
                pos = self._data.find(needle)
        else:
            pos = self._data.rfind(needle, 0, lo + len(needle) - 1)
            if pos < 0:
                pos = self._data.rfind(needle)
        if pos < 0:
            return False
        self.select_range(pos, pos + len(needle) - 1)
        return True

    def next_diff(self, forward: bool = True) -> bool:
        diffs = self.diff_offsets()
        if not diffs:
            return False
        here = self._cursor
        if forward:
            target = next((d for d in diffs if d > here), diffs[0])
        else:
            target = next((d for d in reversed(diffs) if d < here), diffs[-1])
        self.goto(target)
        return True

    # ---- geometry -----------------------------------------------------
    def _measure(self) -> None:
        fm = self.fontMetrics()
        self._cw = fm.horizontalAdvance("0")
        self._rh = fm.height() + 4
        self._addr_digits = max(6, len(f"{self._base + max(len(self._data) - 1, 0):X}"))
        self._pad = 12
        self._hex_x = self._pad + (self._addr_digits + 2) * self._cw
        hex_w = (BYTES_PER_ROW * 3 + BYTES_PER_ROW // GROUP) * self._cw
        self._ascii_x = self._hex_x + hex_w + self._cw * 2
        self._width = self._ascii_x + BYTES_PER_ROW * self._cw + self._pad
        self._header_h = self._rh + 4
        self.horizontalScrollBar().setSingleStep(self._cw)

    def _rows(self) -> int:
        return (len(self._data) + BYTES_PER_ROW - 1) // BYTES_PER_ROW

    def _update_scrollbar(self) -> None:
        self._measure()
        vp = self.viewport()
        visible = max(1, (vp.height() - self._header_h) // self._rh)
        bar = self.verticalScrollBar()
        bar.setRange(0, max(0, self._rows() - visible))
        bar.setPageStep(visible)
        h = self.horizontalScrollBar()
        h.setRange(0, max(0, self._width - vp.width()))
        h.setPageStep(vp.width())

    def resizeEvent(self, e) -> None:  # noqa: N802
        super().resizeEvent(e)
        self._update_scrollbar()

    def changeEvent(self, e) -> None:  # noqa: N802
        super().changeEvent(e)
        self._update_scrollbar()

    def _ensure_visible(self, offset: int) -> None:
        row = offset // BYTES_PER_ROW
        bar = self.verticalScrollBar()
        top, page = bar.value(), bar.pageStep()
        if row < top:
            bar.setValue(row)
        elif row >= top + page:
            bar.setValue(row - page // 2)

    def _hit(self, x: int, y: int) -> int | None:
        row = self.verticalScrollBar().value() + (y - self._header_h) // self._rh
        x += self.horizontalScrollBar().value()
        if x >= self._ascii_x - self._cw:
            col = (x - self._ascii_x) // self._cw
        else:
            rel = max(0, (x - self._hex_x) // self._cw)
            col = (rel - (1 if rel > GROUP * 3 else 0)) // 3
        col = max(0, min(BYTES_PER_ROW - 1, col))
        off = row * BYTES_PER_ROW + col
        if not self._data or row < 0:
            return None
        return min(off, len(self._data) - 1)

    # ---- input --------------------------------------------------------
    def mousePressEvent(self, e: QMouseEvent) -> None:  # noqa: N802
        if e.button() != Qt.LeftButton:
            return
        off = self._hit(int(e.position().x()), int(e.position().y()))
        if off is None:
            return
        self._cursor = off
        if not (e.modifiers() & Qt.ShiftModifier):
            self._anchor = off
        self.viewport().update()
        self._emit()

    def mouseMoveEvent(self, e: QMouseEvent) -> None:  # noqa: N802
        if e.buttons() & Qt.LeftButton:
            off = self._hit(int(e.position().x()), int(e.position().y()))
            if off is not None:
                self._cursor = off
                self._ensure_visible(off)
                self.viewport().update()
                self._emit()

    def keyPressEvent(self, e: QKeyEvent) -> None:  # noqa: N802
        if e.matches(e.StandardKey.Copy):
            self.copy_selection(ascii_=bool(e.modifiers() & Qt.ShiftModifier))
            return
        moves = {
            Qt.Key_Left: -1,
            Qt.Key_Right: 1,
            Qt.Key_Up: -BYTES_PER_ROW,
            Qt.Key_Down: BYTES_PER_ROW,
            Qt.Key_PageUp: -BYTES_PER_ROW * self.verticalScrollBar().pageStep(),
            Qt.Key_PageDown: BYTES_PER_ROW * self.verticalScrollBar().pageStep(),
        }
        if e.key() in moves and self._data:
            new = max(0, min(len(self._data) - 1, self._cursor + moves[e.key()]))
            self._cursor = new
            if not (e.modifiers() & Qt.ShiftModifier):
                self._anchor = new
            self._ensure_visible(new)
            self.viewport().update()
            self._emit()
        elif e.key() == Qt.Key_Home and self._data:
            self.goto(0)
        elif e.key() == Qt.Key_End and self._data:
            self.goto(len(self._data) - 1)
        else:
            super().keyPressEvent(e)

    def copy_selection(self, ascii_: bool = False) -> None:
        chunk = self.selected_bytes()
        text = (
            "".join(printable(b) for b in chunk) if ascii_ else " ".join(f"{b:02X}" for b in chunk)
        )
        QGuiApplication.clipboard().setText(text)

    def _emit(self) -> None:
        if not self._data:
            self.cursor_changed.emit(0, -1)
            return
        lo, hi = self.selection()
        self.cursor_changed.emit(self._base + self._cursor, hi - lo + 1)

    # ---- painting -----------------------------------------------------
    def paintEvent(self, _e) -> None:  # noqa: N802
        p = QPainter(self.viewport())
        pal = self.palette()
        p.fillRect(self.viewport().rect(), pal.color(QPalette.Base))
        p.setFont(self.font())
        fm = self.fontMetrics()
        text = pal.color(QPalette.Text)
        dim = QColor(text)
        dim.setAlphaF(0.35)
        accent = pal.color(QPalette.Highlight)
        sel_bg = QColor(accent)
        sel_bg.setAlphaF(0.55)
        diff_bg = QColor("#e5484d")
        diff_bg.setAlphaF(0.35)
        header_fg = pal.color(QPalette.PlaceholderText)
        xoff = -self.horizontalScrollBar().value()
        ascent = fm.ascent() + 2

        # header
        p.setPen(header_fg)
        p.drawText(self._pad + xoff, self._header_h - 8, "Offset")
        for c in range(BYTES_PER_ROW):
            x = self._hex_x + (c * 3 + c // GROUP) * self._cw + xoff
            p.drawText(x, self._header_h - 8, f"{c:02X}")
        p.drawText(self._ascii_x + xoff, self._header_h - 8, "Decoded text")
        p.setPen(QColor(text.red(), text.green(), text.blue(), 40))
        p.drawLine(0, self._header_h - 2, self.viewport().width(), self._header_h - 2)

        first = self.verticalScrollBar().value()
        visible = (self.viewport().height() - self._header_h) // self._rh + 2
        lo, hi = self.selection()
        data, other = self._data, self._other
        for r in range(first, min(first + visible, self._rows())):
            y = self._header_h + (r - first) * self._rh
            base = r * BYTES_PER_ROW
            p.setPen(header_fg)
            p.drawText(
                self._pad + xoff,
                y + ascent,
                f"{self._base + base:0{self._addr_digits}X}",
            )
            for c in range(BYTES_PER_ROW):
                off = base + c
                if off >= len(data):
                    break
                b = data[off]
                hx = self._hex_x + (c * 3 + c // GROUP) * self._cw + xoff
                ax = self._ascii_x + c * self._cw + xoff
                differs = other is not None and (off >= len(other) or other[off] != b)
                if differs:
                    p.fillRect(QRect(hx - 2, y, self._cw * 2 + 4, self._rh), diff_bg)
                    p.fillRect(QRect(ax, y, self._cw, self._rh), diff_bg)
                if lo <= off <= hi:
                    p.fillRect(QRect(hx - 2, y, self._cw * 2 + 4, self._rh), sel_bg)
                    p.fillRect(QRect(ax, y, self._cw, self._rh), sel_bg)
                p.setPen(dim if b in (0x00, 0xFF) else text)
                p.drawText(hx, y + ascent, f"{b:02X}")
                p.setPen(text if 0x20 <= b < 0x7F else dim)
                p.drawText(ax, y + ascent, printable(b))
        if not data:
            p.setPen(header_fg)
            p.drawText(
                self.viewport().rect(),
                Qt.AlignCenter,
                "No data loaded\nRead a chip or open a .bin file",
            )
