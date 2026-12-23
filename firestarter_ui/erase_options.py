"""The Erase dialog: confirm the erase, and pick a chip or sector erase and a blank check.

A sector erase is offered only for a chip whose protocol family erases one sector at a
non-zero address (``flash_nor_unlock``). Every other family erases the whole chip and ignores
the address. The blank check covers the whole chip, so it cannot follow a sector erase.
"""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QRadioButton,
    QVBoxLayout,
    QWidget,
)

from firestarter_ui import dialogs
from firestarter_ui.chips import Chip

SECTOR_FAMILY = "flash_nor_unlock"
NO_BLANK_AFTER_SECTOR = "The blank check covers the whole chip, so it cannot follow a sector erase"
SECTOR_HINT = "The address of the sector, in hex (0x10000) or decimal"
NO_SECTOR_ZERO = (
    "At address 0 the programmer erases the whole chip. Use Chip erase to clear the first sector"
)


def supports_sector_erase(chip: Chip) -> bool:
    """True when the chip's protocol family can erase one sector."""
    try:
        from firestarter.protocols import PROTOCOLS
    except ImportError:
        return False
    entry = PROTOCOLS.get(chip.protocol)
    return entry is not None and entry[1] == SECTOR_FAMILY


@dataclass(frozen=True)
class EraseOptions:
    sector: int | None  # None: erase the whole chip
    blank_check: bool


def parse_sector(text: str, size: int | None = None) -> int | None:
    """The sector address in hex (0x10000) or decimal, or None when it is not a valid address.

    Address 0 is not a valid sector address: at address 0 the firmware erases the whole chip.
    With ``size``, an address at or past the end of the chip is not valid either.
    """
    try:
        value = int(text.strip(), 0)
    except ValueError:
        return None
    if value <= 0 or (size is not None and value >= size):
        return None
    return value


def _is_zero(text: str) -> bool:
    try:
        return int(text.strip(), 0) == 0
    except ValueError:
        return False


class EraseDialog(QDialog):
    def __init__(self, chip: Chip, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        dialogs.no_min_max(self)
        self.setWindowTitle("Erase chip")
        lay = QVBoxLayout(self)
        lay.addWidget(QLabel(f"Erase {chip.part}? This cannot be undone."))

        self._size = chip.size
        self.chip_radio: QRadioButton | None = None
        self.sector_radio: QRadioButton | None = None
        self.sector_edit: QLineEdit | None = None
        if supports_sector_erase(chip):
            self.chip_radio = QRadioButton("Chip erase")
            self.chip_radio.setChecked(True)
            self.sector_radio = QRadioButton("Sector erase")
            group = QButtonGroup(self)
            group.addButton(self.chip_radio)
            group.addButton(self.sector_radio)
            self.sector_edit = QLineEdit()
            self.sector_edit.setPlaceholderText("0x10000")
            self.sector_edit.setToolTip(SECTOR_HINT)
            lay.addWidget(self.chip_radio)
            row = QHBoxLayout()
            row.addWidget(self.sector_radio)
            row.addWidget(self.sector_edit)
            lay.addLayout(row)
            self.sector_radio.toggled.connect(self._update)
            self.sector_edit.textChanged.connect(self._update)

        self.blank = QCheckBox("Blank check after the erase")
        lay.addWidget(self.blank)

        self.buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        self.erase_btn = self.buttons.addButton("Erase", QDialogButtonBox.AcceptRole)
        cancel = self.buttons.button(QDialogButtonBox.Cancel)
        self.erase_btn.setAutoDefault(False)
        cancel.setDefault(True)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        lay.addWidget(self.buttons)
        self._update()

    def _sector_selected(self) -> bool:
        return self.sector_radio is not None and self.sector_radio.isChecked()

    def _update(self) -> None:
        sector = self._sector_selected()
        if self.sector_edit is not None:
            self.sector_edit.setEnabled(sector)
        if sector:
            self.blank.setChecked(False)
        self.blank.setEnabled(not sector)
        self.blank.setToolTip(NO_BLANK_AFTER_SECTOR if sector else "")
        self.erase_btn.setEnabled(not sector or self._sector() is not None)
        if self.sector_edit is not None:
            zero = sector and _is_zero(self.sector_edit.text())
            self.sector_edit.setToolTip(NO_SECTOR_ZERO if zero else SECTOR_HINT)

    def _sector(self) -> int | None:
        if not self._sector_selected() or self.sector_edit is None:
            return None
        return parse_sector(self.sector_edit.text(), self._size)

    def options(self) -> EraseOptions:
        return EraseOptions(sector=self._sector(), blank_check=self.blank.isChecked())


def ask_erase_options(parent: QWidget | None, chip: Chip) -> EraseOptions | None:
    """Show the Erase dialog. Returns the options, or None when the operator cancels."""
    dlg = EraseDialog(chip, parent)
    accepted = dlg.exec() == QDialog.Accepted
    opts = dlg.options()
    dlg.deleteLater()
    return opts if accepted else None
