"""Smoke tests for the optional desktop GUI. Skipped when PySide6 is absent."""

import os

import pytest

pytest.importorskip("PySide6.QtWidgets")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication  # noqa: E402

from firestarter_ui.chips import ChipFilter, ChipModel, load_chips  # noqa: E402
from firestarter_ui.hexview import HexView  # noqa: E402
from firestarter_ui.runner import classify  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def test_chip_search_ands_terms(app):
    model = ChipModel(load_chips())
    proxy = ChipFilter()
    proxy.setSourceModel(model)
    proxy.set_text("27c256 atmel")
    assert 0 < proxy.rowCount() < model.rowCount()


def test_hexview_compare_and_find(app):
    view = HexView()
    view.set_data(bytes(range(256)))
    assert view.find(b"\x10\x11")
    view.set_compare(bytes(range(255)) + b"\x00")
    assert view.diff_offsets() == [255]


def test_classify_levels():
    assert classify("ERROR: boom") == "error"
