"""The Firmware dialog: the installed firmware, the releases for the board, and Install.

The dialog shows a programmer entry and the releases of this host's line
(``firestarter.api.ReleaseInfo``, newest first). It asks the window, through
``install_requested``, to install one. The window runs the install in its worker thread and
calls ``set_busy`` around it. While the install runs, the dialog cannot be closed: an install
that stops halfway leaves a board that does not start.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from firestarter_ui import dialogs, firmware_check, programmers

if TYPE_CHECKING:
    from firestarter_ui.programmers import Programmer

LOADER_BOARD = "micropetal"  # the only board that has a PY32 ROM loader
NONE_INSTALLED = "none"
BUSY_TEXT = "Installing — do not unplug the board"


def install_board(p: Programmer) -> str | None:
    """The firmware board of ``p``: what it reports, the loader's board, or None (blank)."""
    return LOADER_BOARD if p.is_loader else p.fw_board


def install_action(version: str, current: str | None) -> tuple[str, bool]:
    """The Install button text for ``version`` over ``current``, and the ``force`` it needs.

    The API installs an equal or older version only with ``force``.
    """
    from firestarter import api

    if not current:
        return f"Install {version}", False
    if api.is_newer_firmware(version, current):
        return f"Update to {version}", False
    if api.is_newer_firmware(current, version):
        return f"Downgrade to {version}", True
    return f"Reinstall {version}", True


class FirmwareDialog(QDialog):
    install_requested = Signal(str, bool)  # version, force

    def __init__(self, p: Programmer, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        dialogs.no_min_max(self)
        self.setWindowTitle(f"Firmware — {p.name}")
        self.setMinimumWidth(460)
        self.programmer = p
        self.board = install_board(p)
        self.releases: list[Any] | None = None
        self._busy = False
        lay = QVBoxLayout(self)

        form = QFormLayout()
        form.addRow("Installed", QLabel(p.fw_version or NONE_INSTALLED))
        board = programmers.BOARD_NAMES.get(self.board, self.board) if self.board else None
        form.addRow("Board", QLabel(board or "found when the firmware is installed"))
        lay.addLayout(form)

        self.tree = QTreeWidget()
        self.tree.setColumnCount(3)
        self.tree.setHeaderLabels(["Version", "Channel", "Published"])
        self.tree.setRootIsDecorated(False)
        self.tree.setSelectionMode(QAbstractItemView.SingleSelection)
        self.tree.setMinimumHeight(180)
        self.tree.currentItemChanged.connect(self._update)
        lay.addWidget(self.tree)

        # Only a beta UI offers beta firmware; a stable UI has no such choice.
        self.betas = QCheckBox("Show betas")
        self.betas.setToolTip("List the pre-release firmware too")
        self.betas.setChecked(firmware_check.betas_allowed())
        self.betas.setVisible(firmware_check.betas_allowed())
        self.betas.toggled.connect(self._fill)
        lay.addWidget(self.betas)

        self.status = QLabel("Reading the releases…")
        self.status.setWordWrap(True)
        lay.addWidget(self.status)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)  # the API gives no install progress
        self.progress.setTextVisible(False)
        self.progress.hide()
        lay.addWidget(self.progress)

        buttons = QHBoxLayout()
        buttons.addStretch()
        self.install = QPushButton("Install")
        self.install.setDefault(True)
        self.install.clicked.connect(self._install)
        self.close_btn = QPushButton("Close")
        self.close_btn.clicked.connect(self.reject)
        buttons.addWidget(self.install)
        buttons.addWidget(self.close_btn)
        lay.addLayout(buttons)
        self._update()

    # ---- state ----------------------------------------------------------
    def set_releases(self, releases: list[Any]) -> None:
        self.releases = list(releases)
        self._fill()

    def set_releases_failed(self, text: str) -> None:
        self.releases = None
        self.tree.clear()
        self.status.setText(f"The releases could not be read: {text}")
        self._update()

    def set_busy(self, busy: bool) -> None:
        self._busy = busy
        self.progress.setVisible(busy)
        if busy:
            self.status.setText(BUSY_TEXT)
        else:
            self._fill()
        self._update()

    def is_busy(self) -> bool:
        return self._busy

    def selected(self) -> str | None:
        item = self.tree.currentItem()
        return None if item is None else item.data(0, Qt.UserRole)

    def action(self) -> tuple[str, bool] | None:
        """The Install button text and ``force`` for the selected release, or None."""
        version = self.selected()
        if version is None:
            return None
        return install_action(version, self.programmer.fw_version)

    # ---- closing --------------------------------------------------------
    def reject(self) -> None:
        if not self._busy:  # Esc and the close button do nothing while it installs
            super().reject()

    def closeEvent(self, e) -> None:  # noqa: N802
        if self._busy:
            e.ignore()
        else:
            super().closeEvent(e)

    # ---- internals ------------------------------------------------------
    def _offered(self) -> list[Any]:
        shown = firmware_check.visible(self.releases or [], self.betas.isChecked())
        if self.board is None:
            return shown
        return [r for r in shown if self.board in r["boards"]]

    def _fill(self) -> None:
        keep = self.selected()
        self.tree.clear()
        if self.releases is None:
            self._update()
            return
        installed = self.programmer.fw_version
        items = []
        for r in self._offered():
            version = r["version"]
            mark = " (installed)" if version == installed else ""
            channel = "Beta" if firmware_check.is_beta(version) else "Stable"
            item = QTreeWidgetItem([version + mark, channel, (r.get("published") or "")[:10]])
            item.setData(0, Qt.UserRole, version)
            self.tree.addTopLevelItem(item)
            items.append(item)
        if items:
            kept = [i for i in items if i.data(0, Qt.UserRole) == keep]
            self.tree.setCurrentItem(kept[0] if kept else items[0])  # else the newest
            self.status.setText("")
        else:
            where = f" for {self.board}" if self.board else ""
            hint = (
                " Select Show betas to list the betas."
                if firmware_check.betas_allowed() and not self.betas.isChecked()
                else ""
            )
            self.status.setText(f"No release{where}.{hint}")
        for col in range(3):
            self.tree.resizeColumnToContents(col)
        self._update()

    def _update(self) -> None:
        action = self.action()
        self.install.setText(action[0] if action else "Install")
        self.install.setEnabled(action is not None and not self._busy)
        self.tree.setEnabled(not self._busy)
        self.betas.setEnabled(not self._busy)
        self.close_btn.setEnabled(not self._busy)

    def _install(self) -> None:
        version, action = self.selected(), self.action()
        if version is not None and action is not None and not self._busy:
            self.install_requested.emit(version, action[1])
