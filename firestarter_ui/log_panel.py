"""The Log panel: the run log of the window, a level filter with a Debug mode, and a collapse
button. Collapsed, its bar shows the last warning or error.

In Debug mode the window also shows the package's own log (``firestarter.api.capture_log``),
as ``"debug"`` lines: the serial traffic, the firmware messages and the timing.
"""

from __future__ import annotations

import time
from html import escape
from typing import Any

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtGui import QMouseEvent, QResizeEvent
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QTextEdit,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

LOG_COLORS = {
    "error": "#e5484d",
    "warn": "#f5a524",
    "ok": "#30a46c",
    "info": None,
    "debug": "#8b92a3",
}
FILTERS = ("Debug", "Info", "Warning", "Error")  # each shows its level and the levels above
DEBUG, INFO, WARNING, ERROR = range(len(FILTERS))
PROBLEMS = ("warn", "error")  # the levels the collapsed bar shows
MAX_LINES = 20000  # the panel keeps this many lines; Debug mode can make many


def _stamp(t: float) -> str:
    """The time of a log line: ``HH:MM:SS.mmm``."""
    return time.strftime("%H:%M:%S", time.localtime(t)) + f".{int(t * 1000) % 1000:03d}"


class LogBridge(QObject):
    """Takes a ``LogLine`` in any thread; ``line`` delivers it in the thread of the receiver."""

    line = Signal(object)


class ElidedLabel(QLabel):
    """One line of text, cut with "…" to the width it gets; it never widens its window."""

    clicked = Signal()

    def __init__(self) -> None:
        super().__init__()
        self._full = ""
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.setCursor(Qt.PointingHandCursor)

    def full_text(self) -> str:
        return self._full

    def set_full_text(self, text: str) -> None:
        self._full = text
        self._elide()

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        self._elide()

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)

    def _elide(self) -> None:
        width = max(self.contentsRect().width(), 0)
        self.setText(self.fontMetrics().elidedText(self._full, Qt.ElideRight, width))


class LogPanel(QWidget):
    collapsed_changed = Signal(bool)
    debug_changed = Signal(bool)

    def __init__(self) -> None:
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        self.bar = QWidget()
        bar = QHBoxLayout(self.bar)
        bar.setContentsMargins(0, 0, 0, 0)
        self.toggle = QToolButton()
        self.toggle.setAutoRaise(True)
        self.toggle.setStyleSheet("QToolButton { border: none; padding: 0 4px; background: none; }")
        self.toggle.clicked.connect(lambda: self.set_collapsed(not self.is_collapsed()))
        bar.addWidget(self.toggle)
        bar.addWidget(QLabel("<b>Log</b>"))
        self.last = ElidedLabel()  # the last warning or error, shown while collapsed
        self.last.clicked.connect(lambda: self.set_collapsed(False))
        self.last.hide()
        bar.addSpacing(8)
        bar.addWidget(self.last, 1)
        bar.addStretch()
        self.filter = QComboBox()
        self.filter.addItems(FILTERS)
        self.filter.setItemData(
            DEBUG, "Everything, with the package log and the firmware detail", Qt.ToolTipRole
        )
        self.filter.setCurrentIndex(INFO)
        self.filter.setToolTip("Which lines to show. Debug also runs the operations verbose.")
        self.filter.currentIndexChanged.connect(self._filter_changed)
        clear = QPushButton("Clear")
        clear.clicked.connect(self.clear)
        for w in (self.filter, clear):
            bar.addWidget(w)
        lay.addWidget(self.bar)
        self.view = QTextEdit()
        self.view.setReadOnly(True)
        self.view.setLineWrapMode(QTextEdit.NoWrap)
        self.view.document().setMaximumBlockCount(MAX_LINES)
        font = self.view.font()
        font.setFamily("monospace")
        font.setStyleHint(font.StyleHint.Monospace)
        self.view.setFont(font)
        lay.addWidget(self.view)
        self._lines: list[tuple[str, str, str]] = []
        self._debug = False
        self._show_toggle()

    # ---- collapse -----------------------------------------------------
    def is_collapsed(self) -> bool:
        return self.view.isHidden()

    def set_collapsed(self, collapsed: bool) -> None:
        if collapsed == self.is_collapsed():
            return
        self.view.setHidden(collapsed)
        self._show_toggle()
        self._show_last()
        self.collapsed_changed.emit(collapsed)

    def bar_height(self) -> int:
        return self.bar.sizeHint().height()

    def _show_toggle(self) -> None:
        collapsed = self.is_collapsed()
        self.toggle.setText("▸" if collapsed else "▾")
        self.toggle.setToolTip("Show the log (Ctrl+L)" if collapsed else "Hide the log (Ctrl+L)")

    def _show_last(self) -> None:
        self.last.setHidden(not (self.is_collapsed() and self.last.full_text()))

    def _set_last(self, level: str, text: str) -> None:
        self.last.set_full_text(text)
        self.last.setStyleSheet(f"color: {LOG_COLORS[level]};" if text else "")
        self.last.setToolTip(f"{text}\nShow the log" if text else "")
        self._show_last()

    # ---- lines --------------------------------------------------------
    @property
    def debug(self) -> bool:
        """Debug mode: the package log is shown, and operations run verbose."""
        return self._debug

    def add(self, text: str, level: str = "info", stamp: str | None = None) -> None:
        stamp = stamp or _stamp(time.time())
        self._lines.append((stamp, level, text))
        if len(self._lines) > MAX_LINES:
            del self._lines[: len(self._lines) - MAX_LINES]
        if self._visible(level):
            self._append(stamp, level, text)
        if level in PROBLEMS:
            self._set_last(level, text)

    def add_line(self, line: Any) -> None:
        """Add a ``firestarter.api.LogLine`` from the package log, as a debug line."""
        tag = f" {line.level.upper()}" if line.level in ("warning", "error") else ""
        self.add(f"{line.source}{tag}: {line.text}", "debug", _stamp(line.time))

    def _visible(self, level: str) -> bool:
        mode = self.filter.currentIndex()
        return (
            mode == DEBUG
            or (mode == INFO and level != "debug")
            or (mode == WARNING and level in PROBLEMS)
            or (mode == ERROR and level == "error")
        )

    def _append(self, stamp: str, level: str, text: str) -> None:
        color = LOG_COLORS.get(level)
        body = escape(text)
        if color:
            body = f'<span style="color:{color}">{body}</span>'
        self.view.append(f'<span style="color:#8b92a3">{stamp}</span>&nbsp; {body}')

    def _filter_changed(self) -> None:
        self.view.clear()
        for stamp, level, text in self._lines:
            if self._visible(level):
                self._append(stamp, level, text)
        debug = self.filter.currentIndex() == DEBUG
        if debug != self._debug:
            self._debug = debug
            self.debug_changed.emit(debug)

    def clear(self) -> None:
        self._lines.clear()
        self.view.clear()
        self._set_last("info", "")
