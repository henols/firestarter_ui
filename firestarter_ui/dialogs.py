"""Modal dialogs with a title and a close button only: no minimize or maximize button.

A minimized modal dialog blocks the main window and cannot be seen, so every modal dialog of
the UI gets ``DIALOG_FLAGS``. Use these helpers, not the static ``QInputDialog`` and
``QMessageBox`` functions, which give the window manager's default buttons.
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QInputDialog, QMessageBox, QWidget

DIALOG_FLAGS = Qt.Dialog | Qt.CustomizeWindowHint | Qt.WindowTitleHint | Qt.WindowCloseButtonHint


def no_min_max(dialog: QWidget) -> None:
    """Give ``dialog`` a title bar with only the close button. Call it before it is shown."""
    dialog.setWindowFlags(DIALOG_FLAGS)


def get_text(parent: QWidget | None, title: str, label: str, text: str = "") -> tuple[str, bool]:
    """Ask for one line of text. Returns the text and whether the user clicked OK."""
    box = QInputDialog(parent)
    no_min_max(box)
    box.setWindowTitle(title)
    box.setLabelText(label)
    box.setInputMode(QInputDialog.TextInput)
    box.setTextValue(text)
    ok = box.exec() == QDialog.Accepted
    value = box.textValue()
    box.deleteLater()
    return value, ok


def confirm(parent: QWidget | None, title: str, text: str, *, danger: bool = False) -> bool:
    """Ask Yes / Cancel. With ``danger`` the box has the warning icon and Cancel is the default."""
    box = QMessageBox(
        QMessageBox.Warning if danger else QMessageBox.Question,
        title,
        text,
        QMessageBox.Yes | QMessageBox.Cancel,
        parent,
    )
    no_min_max(box)
    box.setDefaultButton(QMessageBox.Cancel if danger else QMessageBox.Yes)
    answer = box.exec()
    box.deleteLater()
    return answer == QMessageBox.Yes


def ask_save(parent: QWidget | None, title: str, text: str) -> str:
    """Ask Save / Discard / Cancel. Return ``"save"``, ``"discard"`` or ``"cancel"``."""
    box = QMessageBox(
        QMessageBox.Warning,
        title,
        text,
        QMessageBox.Save | QMessageBox.Discard | QMessageBox.Cancel,
        parent,
    )
    no_min_max(box)
    box.setDefaultButton(QMessageBox.Save)
    answer = box.exec()
    box.deleteLater()
    if answer == QMessageBox.Save:
        return "save"
    if answer == QMessageBox.Discard:
        return "discard"
    return "cancel"


def warn(parent: QWidget | None, title: str, text: str) -> None:
    """Show a warning with an OK button."""
    box = QMessageBox(QMessageBox.Warning, title, text, QMessageBox.Ok, parent)
    no_min_max(box)
    box.exec()
    box.deleteLater()
