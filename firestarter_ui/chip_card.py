"""Info cards: a title and a row of facts. The chip card also draws the chip package."""

from __future__ import annotations

from html import escape

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from firestarter_ui.chips import Chip, format_size, protocol_name
from firestarter_ui.pin_layout import PIN_ROW, PinoutWidget, chip_pinout

NO_VALUE = "–"


class InfoCard(QFrame):
    """A title, a line under it and a grid of facts. ``head`` is the top row: a caller can add
    buttons to it. ``name_box`` holds the title and the line: a caller can insert a row above
    the title.

    With ``vertical`` the facts go below the title; else the card is one row: the title block
    with a fixed width, then the facts. Cards in one-row mode line up with each other.
    ``columns`` is the number of facts in one row.
    """

    FACT_WIDTH = 130  # minimum width of one fact column, so the columns line up
    NAME_WIDTH = 300  # width of the name block in one-row mode, so the facts do not move

    def __init__(
        self, hint: str, empty_title: str, columns: int = 3, vertical: bool = False
    ) -> None:
        super().__init__()
        self.setObjectName("card")
        self._hint = hint
        self._empty_title = empty_title
        self._columns = columns
        self._lay = QVBoxLayout(self)
        self.head = QHBoxLayout()
        self.name_box = QVBoxLayout()
        self.title = QLabel(empty_title)
        self.title.setObjectName("title")
        self.sub = QLabel(hint)
        self.sub.setObjectName("muted")
        self.sub.setWordWrap(True)
        self.name_box.addWidget(self.title)
        self.name_box.addWidget(self.sub)
        if vertical:
            self.name_box.addStretch()
        self.grid = QGridLayout()
        self.grid.setHorizontalSpacing(24)
        self.grid.setVerticalSpacing(2)
        for col in range(columns):
            self.grid.setColumnMinimumWidth(col, self.FACT_WIDTH)
        self.grid.setColumnStretch(columns, 1)  # keep the facts at the left

        if vertical:
            self.head.addLayout(self.name_box, 1)
            self._lay.addLayout(self.head)
            self._lay.addSpacing(6)
            self._lay.addLayout(self.grid)
        else:
            box = QWidget()
            box.setFixedWidth(self.NAME_WIDTH)
            box.setLayout(self.name_box)
            self.name_box.setContentsMargins(0, 0, 0, 0)
            self.head.addWidget(box, 0, Qt.AlignVCenter)
            self.head.addSpacing(24)
            facts = QWidget()
            facts.setLayout(self.grid)
            self.grid.setContentsMargins(0, 0, 0, 0)
            self.head.addWidget(facts, 1, Qt.AlignVCenter)
            self._lay.addLayout(self.head)

    def clear(self) -> None:
        """Show the empty title and the hint, with no facts."""
        self._clear_grid()
        self.title.setText(self._empty_title)
        self.sub.setText(self._hint)

    def set_info(self, title: str, sub: str, facts: list[tuple[str, str]]) -> None:
        self._clear_grid()
        self.title.setText(title)
        self.sub.setText(sub)
        n = self._columns
        for i, (k, v) in enumerate(facts):
            row = i // n * 3  # key, value, gap
            key = QLabel(k)
            key.setObjectName("muted")
            self.grid.addWidget(key, row, i % n)
            self.grid.addWidget(QLabel(f"<b>{escape(v)}</b>"), row + 1, i % n)
            if i % n == 0 and i + n < len(facts):
                self.grid.setRowMinimumHeight(row + 2, 10)

    def facts(self) -> dict[str, str]:
        """The shown facts as ``{key: value}`` (values without markup)."""
        out = {}
        for i in range(0, self.grid.count(), 2):
            key = self.grid.itemAt(i).widget().text()
            value = self.grid.itemAt(i + 1).widget().text()
            out[key] = value.removeprefix("<b>").removesuffix("</b>")
        return out

    def _clear_grid(self) -> None:
        while self.grid.count():
            w = self.grid.takeAt(0).widget()
            w.setParent(None)
            w.deleteLater()


class ChipCard(InfoCard):
    """Shows one chip. With ``vertical`` it also draws the chip package below the facts."""

    def __init__(self, hint: str, columns: int = 3, vertical: bool = False) -> None:
        super().__init__(hint, "Select a chip", columns, vertical)
        self._draw_package = vertical
        self.package = QWidget()
        self._package_lay = QVBoxLayout(self.package)
        self._package_lay.setContentsMargins(0, 0, 0, 0)
        if vertical:
            self._lay.addWidget(self.package)
            self._lay.addStretch(1)  # a tall card keeps the facts and the package at the top
        self.pinout: PinoutWidget | None = None
        self._chip: Chip | None = None

    def chip(self) -> Chip | None:
        return self._chip

    def show_chip(self, chip: Chip | None) -> None:
        self._chip = chip
        if self.pinout is not None:
            self.pinout.setParent(None)
            self.pinout.deleteLater()
            self.pinout = None
        if chip is None:
            self.clear()
            return
        extra = chip.aliases.replace(",", ", ")
        self.set_info(
            chip.part,
            f"{chip.manufacturer} · {chip.kind}" + (f" · also {extra}" if "," in extra else ""),
            [
                ("Capacity", format_size(chip.size)),
                ("Pins", f"DIP-{chip.pins}"),
                ("VCC", f"{chip.vcc_mv / 1000:g} V" if chip.vcc_mv else NO_VALUE),
                ("VPP", f"{chip.vpp_mv / 1000:g} V" if chip.vpp_mv else NO_VALUE),
                ("Protocol", protocol_name(chip.protocol)),
            ],
        )
        if not self._draw_package:
            return
        model = chip_pinout(chip)
        if model is not None:
            self.pinout = PinoutWidget(model, row=PIN_ROW, title=False)
            self.pinout.setToolTip(chip.pinout)
            self._package_lay.addWidget(self.pinout)
