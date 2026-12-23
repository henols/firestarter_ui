"""The Adjust voltage window: the chip's rail and window, the live reading, and Start / Stop
through ``FakeSession`` (no port is opened)."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402
from test_ui import _bench, _finish_probe, _log, _wait_idle  # noqa: E402

PORT = "/dev/ttyACM0"  # a bench Uno with firmware


@pytest.fixture
def app():
    return QApplication.instance() or QApplication([])


def _target(chip):
    from firestarter import api

    return api.rail_target(chip)


def _sample(mv, rail="VPE"):
    from firestarter.api import VoltageSample

    return VoltageSample(rail, mv, 5000)


# ---- the dialog alone -------------------------------------------------------------------


def test_the_dialog_shows_the_rail_and_window_of_the_chip(app):
    from firestarter_ui.voltage_dialog import VoltageDialog

    d = VoltageDialog("M2732A", _target("M2732A@INTEL"))
    assert d.rail.currentText() == "VPE"
    assert "25.0 V on VPE" in d.chip_label.text()
    assert d.window_label.text() == "23.75 V – 25.75 V"
    assert d.value.text() == "–" and d.vcc.text() == "VCC –"  # shown before the first sample


@pytest.mark.parametrize(
    ("mv", "red"),
    [(23700, True), (23750, False), (25000, False), (25750, False), (25800, True)],
)
def test_the_reading_is_red_only_outside_the_window(app, mv, red):
    from firestarter_ui.voltage_dialog import VoltageDialog

    d = VoltageDialog("M2732A", _target("M2732A@INTEL"))
    d.show_sample(_sample(mv))
    assert d.value.text() == f"{mv / 1000:.1f} V" or d.value.text() == f"{mv / 1000:.2f} V"
    assert d.vcc.text() == "VCC 5.0 V"
    assert d.is_red() is red


def test_a_reading_back_in_the_window_is_not_red(app):
    from firestarter_ui.voltage_dialog import VoltageDialog

    d = VoltageDialog("M2732A", _target("M2732A@INTEL"))
    d.show_sample(_sample(26000))
    assert d.is_red()
    d.show_sample(_sample(25000))
    assert not d.is_red()


def test_another_rail_than_the_chips_is_never_red(app):
    from firestarter_ui.voltage_dialog import VoltageDialog

    d = VoltageDialog("M2732A", _target("M2732A@INTEL"))
    d.rail.setCurrentText("VPP")
    d.show_sample(_sample(13000, "VPP"))
    assert not d.is_red()


@pytest.mark.parametrize(("chip", "text"), [(None, "No chip selected"), ("AM28C16A", "needs no")])
def test_without_a_target_the_rail_is_free_and_never_red(app, chip, text):
    from firestarter_ui.voltage_dialog import VoltageDialog

    d = VoltageDialog(chip, None)
    assert text in d.chip_label.text()
    assert d.window_label.text() == "–"
    d.rail.setCurrentText("VPE")
    d.show_sample(_sample(30000))
    assert not d.is_red()


def test_start_needs_a_ready_programmer_and_stop_is_always_on(app):
    from firestarter_ui.voltage_dialog import VoltageDialog

    d = VoltageDialog(None, None)
    d.set_ready(False, "No programmer with Firestarter firmware.")
    assert not d.start_btn.isEnabled()
    assert d.status.text() == "No programmer with Firestarter firmware."
    d.set_ready(True)
    assert d.start_btn.isEnabled() and d.start_btn.text() == "Start"
    d.set_ready(False, "The programmer is busy.")  # the reading itself holds the port
    d.set_reading(True)
    assert d.start_btn.isEnabled() and d.start_btn.text() == "Stop"


# ---- the main window ----------------------------------------------------------------------


def _window(app, monkeypatch, chip=None):
    from PySide6.QtCore import QSettings

    from firestarter_ui.app import MainWindow

    _bench(monkeypatch)
    QSettings("firestarter", "firestarter-gui").remove("chip")  # an earlier test can leave one
    win = MainWindow()
    win._load_chips()
    win.set_chip(next(c for c in win.chips if c.cli_name == chip) if chip else None)
    win.settings.remove("port")
    win._refresh_ports()
    _finish_probe(app, win)
    win.port.setCurrentIndex(win.port.findData(PORT))
    return win


def _close(app, win):
    if win.voltage_dialog is not None:
        win.voltage_dialog.reject()
    _wait_idle(app, win)
    win.settings.remove("port")
    win.settings.remove("chip")
    win.close()


def _wait_reading(app, win):
    from PySide6.QtCore import QDeadlineTimer, QEventLoop

    deadline = QDeadlineTimer(5000)
    while win._voltage_last is None and not deadline.hasExpired():
        app.processEvents(QEventLoop.AllEvents, 20)
    assert win._voltage_last is not None


@pytest.mark.parametrize(
    ("chip", "enabled"), [(None, True), ("M2732A@INTEL", True), ("AM28C16A", False)]
)
def test_the_panel_button_is_off_for_a_chip_with_no_vpp(app, monkeypatch, chip, enabled):
    win = _window(app, monkeypatch, chip)
    assert win.voltage_btn.isEnabled() is enabled
    if not enabled:
        assert "needs no programming voltage" in win.voltage_btn.toolTip()
    _close(app, win)


def test_the_tools_entry_is_always_on(app, monkeypatch):
    win = _window(app, monkeypatch, "AM28C16A")
    act = next(a for a in win.menuBar().actions() if a.text() == "&Tools").menu()
    entry = next(a for a in act.actions() if a.text() == "Adjust voltage…")
    assert entry.isEnabled()
    win.port.setCurrentIndex(win.port.findData("/dev/ttyUSB0"))  # no Firestarter firmware
    win._set_enabled()
    assert entry.isEnabled() and not win.voltage_btn.isEnabled()
    entry.trigger()
    d = win.voltage_dialog
    assert d is not None and "needs no" in d.chip_label.text()
    assert not d.start_btn.isEnabled()
    assert d.status.text() == "No programmer with Firestarter firmware."
    _close(app, win)


def test_start_reads_the_rail_and_stop_ends_without_a_dialog(app, monkeypatch, fake_session):
    fake_session.results["read_voltage"] = [24000, 26000]
    win = _window(app, monkeypatch, "M2732A@INTEL")
    win.open_voltage()
    d = win.voltage_dialog
    assert d.start_btn.isEnabled()
    d.start_btn.click()
    _wait_reading(app, win)
    assert d.start_btn.text() == "Stop"
    assert [c[:3] for c in fake_session.calls] == [("read_voltage", PORT, ("VPE",))]
    from PySide6.QtCore import QDeadlineTimer, QEventLoop

    deadline = QDeadlineTimer(5000)
    while d.value.text() != "26.0 V" and not deadline.hasExpired():
        app.processEvents(QEventLoop.AllEvents, 20)
    assert d.value.text() == "26.0 V" and d.is_red()
    d.start_btn.click()  # Stop
    _wait_idle(app, win)
    assert d.start_btn.text() == "Start"
    assert d.value.text() == "26.0 V"  # the last reading stays
    assert win.result_dialog is None  # a stopped reading is logged, not shown
    assert any("VPE reading stopped" in t for t in _log(win, "ok"))
    _close(app, win)


def test_a_rail_change_restarts_the_reading_on_the_new_rail(app, monkeypatch, fake_session):
    win = _window(app, monkeypatch, "M2732A@INTEL")
    win.open_voltage()
    d = win.voltage_dialog
    d.start_btn.click()
    _wait_reading(app, win)
    win._voltage_last = None
    d.rail.setCurrentText("VPP")
    _wait_reading(app, win)
    assert [c[2] for c in fake_session.calls] == [("VPE",), ("VPP",)]
    assert d.start_btn.text() == "Stop"
    _close(app, win)


def test_closing_the_window_stops_the_reading(app, monkeypatch, fake_session):
    win = _window(app, monkeypatch, "M2732A@INTEL")
    win.open_voltage()
    win.voltage_dialog.start_btn.click()
    _wait_reading(app, win)
    win.voltage_dialog.reject()
    _wait_idle(app, win)
    assert win.voltage_dialog is None and win.worker is None
    assert [c[0] for c in fake_session.calls] == ["read_voltage"]
    _close(app, win)


def test_a_failed_reading_opens_the_result_dialog(app, monkeypatch, fake_session):
    from firestarter.api import OperationFailedError

    fake_session.raises["read_voltage"] = OperationFailedError(
        "Reading VPE failed", operation="read VPE"
    )
    win = _window(app, monkeypatch, "M2732A@INTEL")
    win.open_voltage()
    win.voltage_dialog.start_btn.click()
    _wait_idle(app, win)
    assert win.result_dialog is not None
    assert win.voltage_dialog.start_btn.text() == "Start"
    _close(app, win)
