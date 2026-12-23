"""Hex viewer: a virtualised, painted view that stays fast on multi-MiB images."""

from __future__ import annotations

from bisect import bisect_left

from PySide6.QtCore import QRect, Qt, Signal
from PySide6.QtGui import (
    QColor,
    QFontDatabase,
    QGuiApplication,
    QKeyEvent,
    QKeySequence,
    QMouseEvent,
    QPainter,
    QPalette,
    QPen,
    QUndoCommand,
    QUndoStack,
)
from PySide6.QtWidgets import (
    QAbstractScrollArea,
    QHBoxLayout,
    QLabel,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

BYTES_PER_ROW = 16
GROUP = 8  # extra gap after this many bytes


def printable(b: int) -> str:
    return chr(b) if 0x20 <= b < 0x7F else "."


def parse_hex(text: str) -> bytes:
    """Bytes from hex text such as ``DE AD``, ``dead`` or ``0xDE 0xAD``. Raises ValueError."""
    return bytes.fromhex("".join(text.replace("0x", "").replace("0X", "").split()))


class _Replace(QUndoCommand):
    """Replace the bytes at ``offset`` with bytes of the same length.

    A command with ``open_`` set is the first hex digit of a byte. The command of the second digit
    (``closes`` set) merges into it, so that one typed byte is one undo step.
    """

    def __init__(
        self,
        view: HexView,
        offset: int,
        old: bytes,
        new: bytes,
        text: str,
        open_: bool = False,
        closes: bool = False,
    ) -> None:
        super().__init__(text)
        self._view = view
        self._offset = offset
        self._old = old
        self._new = new
        self._open = open_
        self._closes = closes

    def redo(self) -> None:
        self._view._apply(self._offset, self._new)

    def undo(self) -> None:
        self._view._apply(self._offset, self._old)

    def id(self) -> int:
        return 1

    def mergeWith(self, other: QUndoCommand) -> bool:  # noqa: N802
        if (
            isinstance(other, _Replace)
            and self._open
            and other._closes
            and other._offset == self._offset
        ):
            self._new = other._new
            self._open = False
            self.setObsolete(self._new == self._old)
            return True
        return False


class HexView(QAbstractScrollArea):
    """The bytes of a buffer in a hex column and an ASCII column.

    The view is editable unless it is read-only: type hex digits in the hex column or text in
    the ASCII column, fill the selection, or paste. An edit replaces bytes and never changes the
    length. ``undo_stack`` holds the edits; a clean stack means no edit since ``set_data``.
    """

    cursor_changed = Signal(int, int)  # offset, selection length (-1 when no data)
    data_edited = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._data = bytearray()
        self.undo_stack = QUndoStack(self)
        self._read_only = False
        self._column = "hex"  # the column that typing and paste use: "hex" or "ascii"
        self._nibble = False  # True after the first hex digit of the byte at the cursor
        self._other: bytes | None = None
        self._min_rows = 0  # scroll at least this many rows (keeps two views in step)
        self._base = 0
        self._anchor = 0
        self._cursor = 0
        self.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        self.setFocusPolicy(Qt.StrongFocus)
        self.viewport().setCursor(Qt.IBeamCursor)
        self._measure()

    # ---- data ---------------------------------------------------------
    def set_data(self, data: bytes, base_address: int = 0) -> None:
        self._data = bytearray(data)
        self._base = base_address
        self._anchor = self._cursor = 0
        self._nibble = False
        self.undo_stack.clear()
        self._update_scrollbar()
        self.verticalScrollBar().setValue(0)
        self.viewport().update()
        self._emit()

    def data(self) -> bytes:
        return bytes(self._data)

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
        return bytes(self._data[lo : hi + 1])

    # ---- editing ------------------------------------------------------
    def set_read_only(self, read_only: bool) -> None:
        if read_only == self._read_only:
            return
        self._read_only = read_only
        self._nibble = False
        self.viewport().update()

    def is_read_only(self) -> bool:
        return self._read_only

    def undo(self) -> None:
        """Undo the last edit, unless the view is read-only."""
        if not self._read_only:
            self.undo_stack.undo()

    def redo(self) -> None:
        """Redo the last undone edit, unless the view is read-only."""
        if not self._read_only:
            self.undo_stack.redo()

    def editable(self) -> bool:
        return not self._read_only and bool(self._data)

    def column(self) -> str:
        return self._column

    def set_column(self, column: str) -> None:
        """Select the column that typing and paste use: ``"hex"`` or ``"ascii"``."""
        if column not in ("hex", "ascii"):
            raise ValueError(column)
        self._column = column
        self._nibble = False
        self.viewport().update()

    def fill(self, pattern: bytes) -> bool:
        """Write ``pattern`` over the selection, repeated as necessary. One undo step."""
        if not self.editable() or not pattern:
            return False
        lo, hi = self.selection()
        n = hi - lo + 1
        new = (pattern * (n // len(pattern) + 1))[:n]
        self._replace(lo, new, "Fill")
        return True

    def paste(self, text: str) -> bool:
        """Write ``text`` from the start of the selection. One undo step.

        The hex column reads ``text`` as hex digits, the ASCII column as ASCII text. A selection
        of more than one byte limits the length; the end of the buffer always does. Raises
        ValueError, with no change, when the text is not hex (or not ASCII).
        """
        if not self.editable():
            return False
        new = parse_hex(text) if self._column == "hex" else text.encode("ascii")
        if not new:
            return False
        lo, hi = self.selection()
        limit = hi - lo + 1 if hi > lo else len(self._data) - lo
        self._replace(lo, new[:limit], "Paste")
        return True

    def _replace(
        self, offset: int, new: bytes, text: str, open_: bool = False, closes: bool = False
    ) -> None:
        old = bytes(self._data[offset : offset + len(new)])
        if new != old or open_ or closes:
            self.undo_stack.push(_Replace(self, offset, old, new, text, open_, closes))
        else:
            self.select_range(offset, offset + len(new) - 1)

    def _apply(self, offset: int, chunk: bytes) -> None:
        self._data[offset : offset + len(chunk)] = chunk
        self._nibble = False
        self.data_edited.emit()
        self.select_range(offset, offset + len(chunk) - 1)

    def _type_hex(self, digit: int) -> None:
        off = self._cursor
        old = self._data[off]
        if self._nibble:
            self._replace(off, bytes([(old & 0xF0) | digit]), "Type", closes=True)
            self._advance(off)
        else:
            self._replace(off, bytes([(digit << 4) | (old & 0x0F)]), "Type", open_=True)
            self._nibble = True
            self.viewport().update()

    def _type_char(self, ch: int) -> None:
        off = self._cursor
        self._replace(off, bytes([ch]), "Type")
        self._advance(off)

    def _advance(self, off: int) -> None:
        nxt = min(off + 1, len(self._data) - 1)
        self.select_range(nxt, nxt)

    # ---- navigation ---------------------------------------------------
    def goto(self, offset: int) -> None:
        if not self._data:
            return
        offset = max(0, min(offset, len(self._data) - 1))
        self._anchor = self._cursor = offset
        self._nibble = False
        self._ensure_visible(offset)
        self.viewport().update()
        self._emit()

    def select_range(self, start: int, end: int) -> None:
        self._anchor, self._cursor = start, end
        self._ensure_visible(start)
        self.viewport().update()
        self._emit()

    def cursor(self) -> tuple[int, int]:
        """Return ``(anchor, cursor)``: the selection as the user made it."""
        return self._anchor, self._cursor

    def set_selection(self, anchor: int, cursor: int) -> None:
        """Set the selection, clamped to this view's data. Does not scroll."""
        last = max(len(self._data) - 1, 0)
        self._nibble = False
        self._anchor = max(0, min(anchor, last))
        self._cursor = max(0, min(cursor, last))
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

    def set_min_rows(self, rows: int) -> None:
        """Scroll as if the data had at least ``rows`` rows, to match a longer view."""
        self._min_rows = rows
        self._update_scrollbar()

    def _update_scrollbar(self) -> None:
        self._measure()
        vp = self.viewport()
        visible = max(1, (vp.height() - self._header_h) // self._rh)
        bar = self.verticalScrollBar()
        bar.setRange(0, max(0, max(self._rows(), self._min_rows) - visible))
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

    def _column_at(self, x: int) -> str:
        x += self.horizontalScrollBar().value()
        return "ascii" if x >= self._ascii_x - self._cw else "hex"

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
        self._column = self._column_at(int(e.position().x()))
        self._nibble = False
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

    def focusInEvent(self, e) -> None:  # noqa: N802
        super().focusInEvent(e)
        self.viewport().update()

    def focusOutEvent(self, e) -> None:  # noqa: N802
        super().focusOutEvent(e)
        self._nibble = False
        self.viewport().update()

    def focusNextPrevChild(self, next: bool) -> bool:  # noqa: N802
        if self.editable():
            return False  # Tab selects the column; keyPressEvent gets it
        return super().focusNextPrevChild(next)

    def keyPressEvent(self, e: QKeyEvent) -> None:  # noqa: N802
        if e.matches(QKeySequence.StandardKey.Copy):
            self.copy_selection(ascii_=bool(e.modifiers() & Qt.ShiftModifier))
            return
        if self.editable() and self._edit_key(e):
            return
        self._nibble = False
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

    def _edit_key(self, e: QKeyEvent) -> bool:
        """Apply a typed key to the buffer. Return False when the key is not an edit key."""
        if e.modifiers() & (Qt.ControlModifier | Qt.AltModifier | Qt.MetaModifier):
            return False
        if e.key() in (Qt.Key_Tab, Qt.Key_Backtab):
            self.set_column("ascii" if self._column == "hex" else "hex")
            return True
        text = e.text()
        if len(text) != 1:
            return False
        if self._column == "hex":
            if text not in "0123456789abcdefABCDEF":
                return False
            self._type_hex(int(text, 16))
        else:
            if not 0x20 <= ord(text) < 0x7F:
                return False
            self._type_char(ord(text))
        return True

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
                if off == self._cursor and self.editable() and self.hasFocus():
                    if self._column == "ascii":
                        box = QRect(ax, y, self._cw, self._rh)
                    elif self._nibble:
                        box = QRect(hx + self._cw, y, self._cw, self._rh)
                    else:
                        box = QRect(hx - 2, y, self._cw * 2 + 4, self._rh)
                    p.setPen(QPen(text, 1))
                    p.setBrush(Qt.NoBrush)
                    p.drawRect(box.adjusted(0, 0, -1, -1))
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


class CompareView(QWidget):
    """The buffer and an optional compare file, side by side.

    ``left`` holds the buffer and is editable. With a reference set, ``right`` shows the
    reference (read-only), both views mark the bytes that differ, and scrolling and the selection
    stay in step. Without a reference, only ``left`` shows.
    """

    cursor_changed = Signal(int, int)  # offset, selection length (-1 when no data)
    reference_changed = Signal()
    HEADER_H = 22  # height of the pane headers

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.left = HexView()
        self.left.setObjectName("hex")
        self.right = HexView()
        self.right.setObjectName("hex")
        self.right.set_read_only(True)
        self._ref: bytes | None = None
        self._ref_label = ""
        self._diffs: list[int] = []
        self._pos = 0
        self._fresh = True
        self._syncing = False

        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lpane = QWidget()
        ll = QVBoxLayout(lpane)
        ll.setContentsMargins(0, 0, 0, 0)
        self.left_header = QLabel()
        self.left_header.setObjectName("muted")
        self.left_header.setFixedHeight(self.HEADER_H)  # same as the right header: rows line up
        self.left_header.hide()
        ll.addWidget(self.left_header)
        ll.addWidget(self.left)
        self.right_pane = QWidget()
        rl = QVBoxLayout(self.right_pane)
        rl.setContentsMargins(0, 0, 0, 0)
        rhead_w = QWidget()
        rhead_w.setFixedHeight(self.HEADER_H)
        rhead = QHBoxLayout(rhead_w)
        rhead.setContentsMargins(0, 0, 0, 0)
        self.right_header = QLabel()
        self.right_header.setObjectName("muted")
        rhead.addWidget(self.right_header, 1)
        self.close_btn = QToolButton()
        self.close_btn.setText("×")
        self.close_btn.setToolTip("Close the comparison")
        self.close_btn.setAutoRaise(True)
        self.close_btn.setStyleSheet("padding: 0px;")
        self.close_btn.setFixedSize(self.HEADER_H, self.HEADER_H)
        self.close_btn.clicked.connect(lambda: self.set_reference(None))
        rhead.addWidget(self.close_btn)
        rl.addWidget(rhead_w)
        rl.addWidget(self.right)
        self.right_pane.hide()
        lay.addWidget(lpane, 1)
        lay.addWidget(self.right_pane, 1)

        for a, b in ((self.left, self.right), (self.right, self.left)):
            a.verticalScrollBar().valueChanged.connect(b.verticalScrollBar().setValue)
            a.horizontalScrollBar().valueChanged.connect(b.horizontalScrollBar().setValue)
        self.left.cursor_changed.connect(lambda o, n: self._moved(self.left, self.right, o, n))
        self.right.cursor_changed.connect(lambda o, n: self._moved(self.right, self.left, o, n))
        self.left.data_edited.connect(self._compare)

    # ---- reference ----------------------------------------------------
    def has_reference(self) -> bool:
        return self._ref is not None

    def reference(self) -> bytes | None:
        return self._ref

    def set_reference(self, data: bytes | None, label: str = "") -> None:
        """Show ``data`` beside the buffer, or close the comparison with None."""
        self._ref = None if data is None else bytes(data)
        self._ref_label = label
        self.left.set_compare(self._ref)
        top = self.left.verticalScrollBar().value()
        self._syncing = True  # loading the reference must not move the buffer's cursor
        try:
            if self._ref is None:
                self.right.set_data(b"")
                self.right.set_compare(None)
                self.right_pane.hide()
                self.left_header.hide()
            else:
                self.right.set_data(self._ref)
                anchor, cursor = self.left.cursor()
                self.right.set_selection(anchor, cursor)
                self.right_pane.show()
                self.left_header.show()
        finally:
            self._syncing = False
        self.buffer_changed()
        self.left.verticalScrollBar().setValue(top)  # stay where the user was
        self.reference_changed.emit()

    def buffer_changed(self, label: str | None = None) -> None:
        """Call after ``left.set_data``: the marks and the count follow the new buffer."""
        if label is not None:
            self.left_header.setText(f"Buffer: {label}")
        elif not self.left_header.text():
            self.left_header.setText("Buffer")
        self._pos = self.left.cursor()[1]
        self._fresh = True  # the next jump may land on the byte at the cursor itself
        self._compare()

    def _compare(self) -> None:
        """Mark the differences and count them. An edit in the buffer calls this too."""
        if self._ref is None:
            self._diffs = []
            self.left.set_min_rows(0)
            return
        self.right.set_compare(self.left.data())
        self.left.set_compare(self._ref)
        self._diffs = self.left.diff_offsets()
        rows = (max(len(self.left.data()), len(self._ref)) + BYTES_PER_ROW - 1) // BYTES_PER_ROW
        self.left.set_min_rows(rows)
        self.right.set_min_rows(rows)
        self.right.verticalScrollBar().setValue(self.left.verticalScrollBar().value())
        k = len(self._diffs)
        self.right_header.setText(
            f"Compare: {self._ref_label} · {len(self._ref):,} bytes · "
            + ("no differences" if k == 0 else f"{k:,} difference{'s' if k != 1 else ''}")
        )

    def diff_offsets(self) -> list[int]:
        return list(self._diffs)

    def diff_index(self, offset: int) -> int:
        """Return the 1-based number of the difference at ``offset``."""
        return bisect_left(self._diffs, offset) + 1

    # ---- navigation ---------------------------------------------------
    def next_diff(self, forward: bool = True) -> int | None:
        """Go to the next (or previous) difference and return its offset; wraps at the ends.

        The position is kept here, not in a view, so offsets past the end of the shorter
        file are reached too.
        """
        diffs = self._diffs
        if not diffs:
            return None
        here = self._pos
        if self._fresh:
            here += -1 if forward else 1
        if forward:
            target = next((d for d in diffs if d > here), diffs[0])
        else:
            target = next((d for d in reversed(diffs) if d < here), diffs[-1])
        self._syncing = True
        try:
            self.left.goto(target)
            self.right.goto(target)
        finally:
            self._syncing = False
        self._pos = target
        self._fresh = False
        self.cursor_changed.emit(target, 1)
        return target

    def _moved(self, source: HexView, other: HexView, offset: int, length: int) -> None:
        if self._syncing:
            return
        if self._ref is None and source is self.right:
            return  # the hidden reference view (cleared on close)
        anchor, cursor = source.cursor()
        if self._ref is not None:
            self._syncing = True
            try:
                other.set_selection(anchor, cursor)
            finally:
                self._syncing = False
        self._pos = cursor
        self._fresh = False
        self.cursor_changed.emit(offset, length)
