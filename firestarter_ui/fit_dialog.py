"""The fit dialog: make a binary as large as the chip, by padding, offset or truncation.

The file on disk is never changed: the dialog gives the bytes for the buffer.
"""

from __future__ import annotations

import re

from PySide6.QtWidgets import (
    QButtonGroup,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QRadioButton,
    QVBoxLayout,
    QWidget,
)

from firestarter_ui import dialogs, image
from firestarter_ui.chips import format_size

HEX_DIGITS = re.compile(r"[0-9a-f]+")


def parse_hex(text: str) -> int | None:
    """A hex number with or without ``0x``, or None when the text is not one.

    Only hex digits are a number: a sign ("-1") or an underscore gives None.
    """
    t = text.strip().lower().removeprefix("0x")
    if not HEX_DIGITS.fullmatch(t):
        return None
    return int(t, 16)


class FitDialog(QDialog):
    def __init__(
        self, data: bytes, name: str, part: str, size: int, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        dialogs.no_min_max(self)
        self.setWindowTitle("Fit binary to chip")
        self._data = data
        self._size = size
        lay = QVBoxLayout(self)
        head = QLabel(
            f"{name} is {len(data):,} bytes ({format_size(len(data))}). "
            f"{part} is {size:,} bytes ({format_size(size)})."
        )
        head.setWordWrap(True)
        lay.addWidget(head)

        self.pad = QRadioButton("Pad, and place the data at an offset")
        self.truncate = QRadioButton("Truncate to the chip size")
        group = QButtonGroup(self)
        group.addButton(self.pad)
        group.addButton(self.truncate)
        (self.truncate if len(data) > size else self.pad).setChecked(True)
        lay.addWidget(self.pad)
        lay.addWidget(self.truncate)

        form = QFormLayout()
        self.offset = QLineEdit("0")
        self.offset.setToolTip("The chip address of the first byte of the file, in hex")
        self.fill = QLineEdit(f"{image.ERASED:02X}")
        self.fill.setToolTip("The byte value of the addresses that the file does not fill, in hex")
        form.addRow("Offset (hex):", self.offset)
        form.addRow("Fill byte (hex):", self.fill)
        lay.addLayout(form)

        self.summary = QLabel()
        self.summary.setWordWrap(True)
        lay.addWidget(self.summary)

        self.buttons = QDialogButtonBox()
        self.ok = self.buttons.addButton("Fit to chip", QDialogButtonBox.AcceptRole)
        self.buttons.addButton("Keep as is", QDialogButtonBox.RejectRole)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        lay.addWidget(self.buttons)

        for w in (self.offset, self.fill):
            w.textChanged.connect(self._update)
        self.pad.toggled.connect(self._update)
        self._update()

    def values(self) -> tuple[int, int] | None:
        """The offset and the fill byte, or None when either is not valid."""
        offset = 0 if self.truncate.isChecked() else parse_hex(self.offset.text())
        fill = parse_hex(self.fill.text())
        if offset is None or not 0 <= offset < self._size or fill is None or not 0 <= fill <= 0xFF:
            return None
        return offset, fill

    def result_data(self) -> bytes:
        """The chip-sized bytes for the buffer. Call it only when ``values()`` is not None."""
        values = self.values()
        assert values is not None
        offset, fill = values
        return image.fit(self._data, self._size, offset, fill)

    def _update(self) -> None:
        self.offset.setEnabled(self.pad.isChecked())
        values = self.values()
        self.ok.setEnabled(values is not None)
        if values is None:
            self.summary.setText(
                f"Give an offset below {self._size:#x} and a fill byte from 00 to FF."
            )
            return
        offset, fill = values
        cut = image.dropped(len(self._data), self._size, offset)
        filled = self._size - (len(self._data) - cut)
        text = [f"The buffer becomes {self._size:,} bytes."]
        if filled:
            text.append(f"{filled:,} bytes are filled with {fill:02X}.")
        if cut:
            text.append(f"The last {cut:,} bytes of the file are cut off.")
        self.summary.setText(" ".join(text))
