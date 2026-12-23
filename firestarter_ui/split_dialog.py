"""The split dialog: save a binary as chip-sized parts, optionally as even/odd byte lanes.

The dialog only plans the files. The caller writes them.
"""

from __future__ import annotations

import os

from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from firestarter_ui import dialogs, image
from firestarter_ui.chips import format_size

LANES = ("even", "odd")  # the lane names of a 16-bit pair: lane 0 holds the even bytes


def parse_size(text: str) -> int | None:
    """A byte count in decimal or with a ``0x`` prefix, or None when the text is not one."""
    try:
        value = int(text.strip(), 0)
    except ValueError:
        return None
    return value if value > 0 else None


def plan_files(data: bytes, base: str, part_size: int, interleave: bool) -> list[tuple[str, bytes]]:
    """The file names and contents of the split. One part per stream drops the part number."""
    streams = list(zip(LANES, image.deinterleave(data))) if interleave else [("", data)]
    out = []
    for lane, stream in streams:
        stem = f"{base}_{lane}" if lane else base
        parts = image.split(stream, part_size)
        for n, part in enumerate(parts):
            name = f"{stem}.bin" if len(parts) == 1 else f"{stem}_{n}.bin"
            out.append((name, part))
    return out


class SplitDialog(QDialog):
    def __init__(
        self,
        data: bytes,
        base: str,
        part_size: int | None,
        folder: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        dialogs.no_min_max(self)
        self.setWindowTitle("Split binary")
        self.resize(520, 420)
        self._data = data
        lay = QVBoxLayout(self)
        lay.addWidget(QLabel(f"The buffer is {len(data):,} bytes ({format_size(len(data))})."))

        form = QFormLayout()
        self.part_size = QLineEdit(f"{part_size:#x}" if part_size else "")
        self.part_size.setPlaceholderText("bytes, like 0x8000 or 32768")
        form.addRow("Part size:", self.part_size)
        self.interleave = QComboBox()
        self.interleave.addItems(["None", "Even / odd bytes (16-bit pairs)"])
        form.addRow("Interleave:", self.interleave)
        row = QHBoxLayout()
        self.folder = QLineEdit(folder)
        row.addWidget(self.folder, 1)
        browse = QPushButton("Browse…")
        browse.clicked.connect(self._browse)
        row.addWidget(browse)
        form.addRow("Folder:", row)
        self.base = QLineEdit(base)
        form.addRow("Base name:", self.base)
        lay.addLayout(form)

        self.preview = QListWidget()
        lay.addWidget(self.preview, 1)

        self.buttons = QDialogButtonBox()
        self.ok = self.buttons.addButton("Save parts", QDialogButtonBox.AcceptRole)
        self.buttons.addButton(QDialogButtonBox.Cancel)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        lay.addWidget(self.buttons)

        for w in (self.part_size, self.folder, self.base):
            w.textChanged.connect(self._update)
        self.interleave.currentIndexChanged.connect(self._update)
        self._update()

    def files(self) -> list[tuple[str, bytes]]:
        """The full paths and contents to write, or an empty list when a field is not valid."""
        size = parse_size(self.part_size.text())
        folder = self.folder.text().strip()
        base = self.base.text().strip()
        if size is None or not folder or not base:
            return []
        plan = plan_files(self._data, base, size, self.interleave.currentIndex() == 1)
        return [(os.path.join(folder, name), part) for name, part in plan]

    def _browse(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Folder for the parts", self.folder.text())
        if path:
            self.folder.setText(path)

    def _update(self) -> None:
        files = self.files()
        self.ok.setEnabled(bool(files))
        self.preview.clear()
        for path, part in files:
            self.preview.addItem(f"{os.path.basename(path)} · {len(part):,} bytes")
