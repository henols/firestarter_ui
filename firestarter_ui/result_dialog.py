"""The result of an operation in a small dialog: an icon, a headline, the facts and details."""

from __future__ import annotations

from collections.abc import Callable
from html import escape

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLayout,
    QListWidget,
    QPlainTextEdit,
    QPushButton,
    QToolButton,
    QVBoxLayout,
)

from firestarter_ui.chips import Chip
from firestarter_ui.dialogs import no_min_max
from firestarter_ui.results import ERROR, OK, WARN, Result

LEVEL_COLORS = {OK: "#30a46c", WARN: "#f5a524", ERROR: "#e5484d"}
LEVEL_ICONS = {OK: "✔", WARN: "!", ERROR: "✖"}
SHORT_DETAILS = 3  # up to this many detail lines are shown as text, not in a details box


class ResultDialog(QDialog):
    """Shows one ``Result``. ``on_goto`` shows a range in the hex view; ``on_select`` picks a
    chip. The window passes them; a button is shown only when the result has a use for it."""

    def __init__(
        self,
        result: Result,
        parent=None,
        on_goto: Callable[[int, int], None] | None = None,
        on_select: Callable[[Chip], None] | None = None,
    ) -> None:
        super().__init__(parent)
        no_min_max(self)
        self.outcome = result
        self.setWindowTitle(result.title)
        lay = QVBoxLayout(self)
        lay.setSpacing(10)
        lay.setSizeConstraint(QLayout.SetMinimumSize)  # never squeeze the facts

        head = QHBoxLayout()
        color = LEVEL_COLORS[result.level]
        self.icon = QLabel(LEVEL_ICONS[result.level])
        self.icon.setFixedSize(40, 40)
        self.icon.setAlignment(Qt.AlignCenter)
        self.icon.setStyleSheet(
            f"background: {color}; color: white; border-radius: 20px;"
            "font-size: 20px; font-weight: bold;"
        )
        head.addWidget(self.icon, 0, Qt.AlignTop)
        text = QVBoxLayout()
        self.headline = QLabel(result.headline)
        self.headline.setObjectName("title")
        self.headline.setWordWrap(True)
        self.headline.setMinimumWidth(420)  # the dialog's width; the layout keeps its minimum
        self.subtitle = QLabel(result.subtitle)
        self.subtitle.setObjectName("muted")
        self.subtitle.setWordWrap(True)
        text.addWidget(self.headline)
        text.addWidget(self.subtitle)
        self.subtitle.setVisible(bool(result.subtitle))
        head.addLayout(text, 1)
        lay.addLayout(head)

        if result.facts:
            form = QFormLayout()
            form.setHorizontalSpacing(24)
            form.setContentsMargins(50, 0, 0, 0)
            for key, value in result.facts:
                label = QLabel(key)
                label.setObjectName("muted")
                val = QLabel(f"<b>{escape(value)}</b>")
                val.setTextInteractionFlags(Qt.TextSelectableByMouse)
                val.setWordWrap(True)
                form.addRow(label, val)
            lay.addLayout(form)

        self.chip_list: QListWidget | None = None
        if result.candidates and on_select is not None:
            lay.addWidget(QLabel("Chips with this ID:"))
            self.chip_list = QListWidget()
            for c in result.candidates:
                self.chip_list.addItem(f"{c.part} — {c.manufacturer}")
            self.chip_list.setCurrentRow(0)
            rows = min(self.chip_list.count(), 6)
            self.chip_list.setFixedHeight(
                max(self.chip_list.sizeHintForRow(0), self.fontMetrics().height() + 8) * rows
                + 2 * self.chip_list.frameWidth()
                + 4
            )
            self.chip_list.itemDoubleClicked.connect(lambda _: self._select(on_select))
            lay.addWidget(self.chip_list)

        self.details: QPlainTextEdit | None = None
        self.details_btn: QToolButton | None = None
        self.note: QLabel | None = None
        short = len(result.details) <= SHORT_DETAILS and result.first_range is None
        if result.details and self.chip_list is None and short:
            # a few lines (a reason, a cause, a note): shown as text, no toggle
            self.note = QLabel("\n".join(result.details))
            self.note.setWordWrap(True)
            self.note.setTextInteractionFlags(Qt.TextSelectableByMouse)
            self.note.setContentsMargins(50, 0, 0, 0)
            lay.addWidget(self.note)
        elif result.details and self.chip_list is None:
            self.details_btn = QToolButton()
            self.details_btn.setCheckable(True)
            self.details_btn.setToolButtonStyle(Qt.ToolButtonTextOnly)
            self.details_btn.setStyleSheet("border: none;")
            self.details = QPlainTextEdit("\n".join(result.details))
            self.details.setReadOnly(True)
            font = self.details.font()
            font.setFamily("monospace")
            font.setStyleHint(font.StyleHint.Monospace)
            self.details.setFont(font)
            lines = min(len(result.details), 12)
            self.details.setFixedHeight(
                self.details.fontMetrics().lineSpacing() * lines
                + 2 * self.details.frameWidth()
                + 12
            )
            lay.addWidget(self.details_btn, 0, Qt.AlignLeft)
            lay.addWidget(self.details)
            self.details_btn.setChecked(result.level != OK)
            self._show_details(result.level != OK)
            self.details_btn.toggled.connect(self._toggle_details)

        buttons = QDialogButtonBox()
        self.buttons: dict[str, QPushButton] = {}
        if result.first_range is not None and on_goto is not None:
            start, end = result.first_range
            b = buttons.addButton("Go to first difference", QDialogButtonBox.ActionRole)
            b.clicked.connect(lambda: self._goto(on_goto, start, end))
            self.buttons["goto"] = b
        if self.chip_list is not None and on_select is not None:
            b = buttons.addButton("Select chip", QDialogButtonBox.ActionRole)
            b.clicked.connect(lambda: self._select(on_select))
            self.buttons["select"] = b
        ok = buttons.addButton(QDialogButtonBox.Ok)
        ok.setDefault(True)
        ok.setFocus()
        buttons.accepted.connect(self.accept)
        self.buttons["ok"] = ok
        lay.addWidget(buttons)

    def _show_details(self, on: bool) -> None:
        assert self.details is not None and self.details_btn is not None
        self.details.setVisible(on)
        self.details_btn.setText("Details ▾" if on else "Details ▸")

    def _toggle_details(self, on: bool) -> None:
        self._show_details(on)
        self.adjustSize()

    def _goto(self, on_goto: Callable[[int, int], None], start: int, end: int) -> None:
        on_goto(start, end)
        self.accept()

    def _select(self, on_select: Callable[[Chip], None]) -> None:
        assert self.chip_list is not None
        row = self.chip_list.currentRow()
        if row >= 0:
            on_select(self.outcome.candidates[row])
        self.accept()

    def details_text(self) -> str:
        """The detail lines as shown, in the note or in the details box."""
        if self.note is not None:
            return self.note.text()
        return self.details.toPlainText() if self.details is not None else ""

    def facts(self) -> dict[str, str]:
        return dict(self.outcome.facts)
