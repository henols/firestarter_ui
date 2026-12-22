"""Chip search dialog: find the chip in the socket and select it."""

from __future__ import annotations

from PySide6.QtCore import QEvent, QObject, Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from firestarter_ui.chip_card import ChipCard
from firestarter_ui.chips import ALL, Chip, ChipFilter, ChipModel
from firestarter_ui.dialogs import no_min_max


class ChipPicker(QDialog):
    """Search the chip database. Emits ``chosen`` when the user selects a chip."""

    chosen = Signal(object)

    def __init__(self, chips: list[Chip], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        no_min_max(self)
        self.setWindowTitle("Search chips")
        self.resize(1100, 720)
        self.model = ChipModel(chips, self)
        self.proxy = ChipFilter(self)
        self.proxy.setSourceModel(self.model)

        lay = QVBoxLayout(self)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search chips — e.g. 27c256, atmel, flash…")
        self.search.setClearButtonEnabled(True)
        self.search.installEventFilter(self)
        lay.addWidget(self.search)

        frow = QHBoxLayout()
        self.kind = QComboBox()
        self.kind.addItems([ALL, *sorted({c.kind for c in chips if c.kind})])
        self.kind.setItemText(0, "All types")
        self.pins = QComboBox()
        self.pins.addItems([ALL, *sorted({str(c.pins) for c in chips}, key=int)])
        self.pins.setItemText(0, "Any pin count")
        frow.addWidget(self.kind)
        frow.addWidget(self.pins)
        lay.addLayout(frow)

        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableView.SelectRows)
        self.table.setSelectionMode(QTableView.SingleSelection)
        self.table.setEditTriggers(QTableView.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.setShowGrid(False)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(0, Qt.AscendingOrder)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(False)
        for i, w in enumerate((110, 150, 110, 80, 50)):
            self.table.setColumnWidth(i, w)
        header.setSectionResizeMode(1, QHeaderView.Stretch)  # Manufacturer takes the spare width
        self.table.doubleClicked.connect(self.accept)

        self.card = ChipCard(
            "Select a chip in the list to see its facts.", columns=2, vertical=True
        )
        # The list and the info panel have the same width and height, also when the dialog
        # is resized.
        self.side = self.card
        panels = QHBoxLayout()
        panels.addWidget(self.table, 1)
        panels.addWidget(self.card, 1)
        lay.addLayout(panels, 1)

        bottom = QHBoxLayout()
        self.count = QLabel()
        self.count.setObjectName("muted")
        bottom.addWidget(self.count)
        bottom.addStretch()
        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.buttons.button(QDialogButtonBox.Ok).setText("Select")
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        bottom.addWidget(self.buttons)
        lay.addLayout(bottom)

        self.search.textChanged.connect(self._filter)
        self.kind.currentIndexChanged.connect(self._filter)
        self.pins.currentIndexChanged.connect(self._filter)
        self.table.selectionModel().selectionChanged.connect(self._selected)
        self._filter()

    def chip(self) -> Chip | None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return None
        return self.model.chip_at(self.proxy.mapToSource(rows[0]).row())

    def open_for(self, current: Chip | None) -> None:
        """Show the dialog with ``current`` selected, if the filter shows it."""
        if current is not None:
            self._select(current)
        self.search.setFocus()
        self.search.selectAll()
        self.open()

    def accept(self) -> None:
        chip = self.chip()
        if chip is None:
            return
        super().accept()
        self.chosen.emit(chip)

    def _select(self, chip: Chip) -> None:
        for row in range(self.proxy.rowCount()):
            src = self.proxy.mapToSource(self.proxy.index(row, 0)).row()
            if self.model.chip_at(src) == chip:
                self.table.selectRow(row)
                self.table.scrollTo(self.proxy.index(row, 0))
                return

    def _filter(self) -> None:
        self.proxy.set_text(self.search.text())
        self.proxy.set_kind(ALL if self.kind.currentIndex() <= 0 else self.kind.currentText())
        self.proxy.set_pins(ALL if self.pins.currentIndex() <= 0 else self.pins.currentText())
        self.count.setText(f"{self.proxy.rowCount()} of {self.model.rowCount()} chips")
        # A new search selects the best (top) match.
        self.table.clearSelection()
        if self.proxy.rowCount():
            self.table.selectRow(0)
            self.table.scrollToTop()
        self._selected()

    def _selected(self) -> None:
        chip = self.chip()
        self.card.show_chip(chip)
        self.buttons.button(QDialogButtonBox.Ok).setEnabled(chip is not None)

    def eventFilter(self, obj: QObject, event: QEvent) -> bool:  # noqa: N802
        # Up/Down in the search box move the selection in the table.
        if obj is self.search and event.type() == QEvent.KeyPress:
            key = event.key()  # type: ignore[attr-defined]
            if key in (Qt.Key_Up, Qt.Key_Down, Qt.Key_PageUp, Qt.Key_PageDown):
                self.table.setFocus()
                self.table.keyPressEvent(event)  # type: ignore[arg-type]
                self.search.setFocus()
                return True
        return super().eventFilter(obj, event)
