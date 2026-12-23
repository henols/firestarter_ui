"""The shield jumper drawing: headers from ``firestarter.api.jumper_settings``."""

import os

import pytest

pytest.importorskip("PySide6.QtWidgets")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from firestarter.api import jumper_settings  # noqa: E402
from PySide6.QtWidgets import QApplication, QLabel  # noqa: E402

from firestarter_ui.jumper_view import JumperView  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def test_the_view_draws_each_header_with_its_instruction_and_notes(app):
    view = JumperView()
    settings = jumper_settings("Rev 1", "AM2716")
    view.set_settings(settings)
    assert not view.isHidden()
    assert [d.header.name for d in view.drawings] == ["JP2", "JP1", "JP3"]
    assert view.instructions() == ["Does not matter.", "Bridge B to 5V.", "Does not matter."]
    assert settings.notes
    labels = [w.text() for w in view.findChildren(QLabel)]
    assert all(note in labels for note in settings.notes)
    assert not any(t.startswith("Shield jumpers") for t in labels)  # no caption
    view.grab()  # paints without an error


def test_the_zif_pole_is_below_the_common_pad(app):
    view = JumperView()
    view.set_settings(jumper_settings("Rev 2.2", "AM2716"))
    (drawing,) = view.drawings
    centers = drawing.centers()
    common, zif = centers[drawing.header.common], centers[drawing.header.bridge]
    assert common.x() == zif.x() and zif.y() > common.y()
    view.grab()


def test_none_hides_the_view_and_drops_the_drawings(app):
    view = JumperView()
    view.set_settings(jumper_settings("Rev 2.1"))
    assert view.drawings and not view.isHidden()
    view.set_settings(None)
    assert view.drawings == [] and view.isHidden() and view.instructions() == []
