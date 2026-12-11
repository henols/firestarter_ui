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
    assert classify("Not blank, at 0x000010, v: 0x00") == "error"
    assert classify("Blank check for W27C512 failed.") == "error"
    assert classify("Blank checking EPROM W27C512") == "info"
    assert classify("Look at the token") == "info"
    assert classify("Blank check for W27C512 successful (1.20s).") == "ok"
    assert classify("Chip OK") == "ok"


def test_classify_ignores_timing_suffix():
    assert classify("Read complete (1.20s, 45.3 KiB/s). Data saved to a.bin") == "ok"
    assert classify("Write to W27C512 successful (1.20s, 45.3 KiB/s).") == "ok"
    assert (
        classify(
            "Write to W27C512: verified -- the read-back matches. "
            "(write 1.20s, 45.3 KiB/s; verify 0.88s, 60.0 KiB/s)"
        )
        == "ok"
    )
    assert classify("RAM test PASSED: 62256 (March C-, 32768 bytes, 1.20s)") == "ok"
    assert classify("Write to W27C512 failed (0.50s).") == "error"


def test_runner_failed_start_releases_busy(app, monkeypatch):
    from PySide6.QtCore import QDeadlineTimer, QEventLoop

    from firestarter_ui import runner as runner_mod

    monkeypatch.setattr(runner_mod.sys, "executable", "/nonexistent/python")
    r = runner_mod.Runner()
    done = []
    r.finished.connect(lambda code, crashed: done.append((code, crashed)))
    assert r.run(["hw"])
    deadline = QDeadlineTimer(5000)
    while not done and not deadline.hasExpired():
        app.processEvents(QEventLoop.AllEvents, 50)
    assert done == [(-1, True)]
    assert not r.busy()


def test_main_window_builds(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    assert win.windowTitle()
    win.close()


def test_main_window_chip_info(app, monkeypatch):
    from firestarter_ui import eprom_info_dialog
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win._load_chips()
    win.search.setText("W27C512")
    win._filter()
    assert win.current_chip() is not None
    assert win.info_btn.isEnabled()
    assert win.info_act.isEnabled()
    shown = []
    monkeypatch.setattr(
        eprom_info_dialog,
        "show_eprom_info",
        lambda db, name, parent: shown.append(name) or object(),
    )
    win.show_chip_info()
    assert shown == [win.current_chip().cli_name]
    win.close()
