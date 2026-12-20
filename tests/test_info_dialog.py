import os

import pytest

pytest.importorskip("PySide6.QtWidgets")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QTabWidget  # noqa: E402

from firestarter_ui.chips import load_chips  # noqa: E402
from firestarter_ui.pin_layout import PIN_ROW, show_pin_layout  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture(scope="module")
def chips():
    return {c.part: c for c in load_chips()}


@pytest.mark.parametrize("part", ["W27C512", "27C128", "27C040", "AT28C256"])
def test_pin_layout_shows_the_name_and_the_compact_ic(app, chips, part):
    chip = chips[part]
    dlg = show_pin_layout(chip)
    assert dlg is not None, part
    assert dlg.windowTitle() == f"Pin layout — {chip.part}"
    assert dlg.title.text() == chip.part
    assert dlg.pinout.row == PIN_ROW  # the drawing from the search window
    assert not dlg.pinout.show_title
    assert dlg.pinout.model["pin_count"] == chip.pins
    assert dlg.findChild(QTabWidget) is None  # no facts table or jumper tabs
    assert not dlg.grab().isNull()
    dlg.close()
