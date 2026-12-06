import os

import pytest

pytest.importorskip("PySide6.QtWidgets")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication  # noqa: E402

from firestarter_ui.eprom_info_data import get_eprom_info  # noqa: E402
from firestarter_ui.eprom_info_dialog import EpromInfoDialog  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.mark.parametrize("name", ["W27C512", "27C128", "27C040", "AT28C256"])
def test_dialog_renders(app, name):
    from firestarter.database import EpromDatabase

    info = get_eprom_info(EpromDatabase(), name)
    assert info is not None, name
    dlg = EpromInfoDialog(info)
    dlg.show()
    assert not dlg.grab().isNull()
