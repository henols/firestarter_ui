"""The Board settings dialog: it shows what the board stores and writes the changes, through
``FakeSession`` (no port is opened)."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402
from test_ui import _bench, _finish_probe, _log, _wait_idle  # noqa: E402

PORT = "/dev/ttyACM0"  # the first bench Uno: firmware, Rev 2.1 override on a Rev 2.0-class board


@pytest.fixture
def app():
    return QApplication.instance() or QApplication([])


def _config(override=None, r1=270000, r2=44000, bandgap_mv=1100, bandgap_adc=225):
    from firestarter.api import Calibration, HardwareConfig

    return HardwareConfig(override, Calibration(r1, r2, bandgap_mv, bandgap_adc))


def _window(app, monkeypatch):
    from firestarter_ui.app import MainWindow

    _bench(monkeypatch)
    win = MainWindow()
    win.settings.remove("port")
    win._refresh_ports()
    _finish_probe(app, win)
    win.port.setCurrentIndex(win.port.findData(PORT))
    return win


def _open(app, win, fake_session, config):
    fake_session.results["hardware_config"] = config
    win.open_board_settings()
    _wait_idle(app, win)
    assert win.board_dialog is not None
    return win.board_dialog


def _close(app, win):
    if win.board_dialog is not None:
        win.board_dialog.reject()
    app.processEvents()
    win.settings.remove("port")
    win.close()


def test_board_settings_need_a_programmer_with_firmware(app, monkeypatch):
    win = _window(app, monkeypatch)
    assert win.board_btn.isEnabled() and win.board_act.isEnabled()
    win.port.setCurrentIndex(win.port.findData("/dev/ttyUSB0"))  # no Firestarter firmware
    win._set_enabled()
    assert not win.board_btn.isEnabled() and not win.board_act.isEnabled()
    _close(app, win)


def test_the_dialog_shows_what_the_board_stores(app, monkeypatch, fake_session):
    win = _window(app, monkeypatch)
    d = _open(app, win, fake_session, _config(override=3, r1=280000, bandgap_mv=1083))
    assert [c[:2] for c in fake_session.calls] == [("hardware_config", PORT)]
    assert d.detected.text() == "Rev 2.0-class"
    assert d.override.currentText() == "Rev 2.1"
    assert (d.r1.value(), d.r2.value()) == (280000, 44000)
    assert d.reference.text() == "1083 mV"
    assert d.calibrate.isEnabled() and d.reset.isEnabled()
    assert not d.apply.isEnabled()  # nothing changed yet
    assert win.result_dialog is None  # a read shows no result dialog
    assert any("override Rev 2.1, R1 280,000 Ω" in t for t in _log(win))
    assert PORT not in d.windowTitle()
    _close(app, win)


def test_apply_writes_only_the_changes_and_probes_again(app, monkeypatch, fake_session):
    from firestarter_ui import programmers

    win = _window(app, monkeypatch)
    probed = []
    probe = programmers.probe
    monkeypatch.setattr(programmers, "probe", lambda p: probed.append(p.port) or probe(p))
    d = _open(app, win, fake_session, _config())
    d.override.setCurrentIndex(d.override.findData(4))
    d.r1.setValue(280000)
    assert d.changes() == {"revision": 4, "r1": 280000}
    fake_session.results["hardware_config"] = _config(override=4, r1=280000)  # the read-back
    d.apply.click()
    _wait_idle(app, win)
    assert fake_session.calls[1][0] == "set_hardware_config"
    assert fake_session.calls[1][3] == {"revision": 4, "r1": 280000}
    assert win.result_dialog is None  # stored: only the log and the status bar say so
    assert any("Board settings stored" in t for t in _log(win, "ok"))
    assert d.override.currentText() == "Rev 2.2" and not d.apply.isEnabled()
    assert win.board_dialog is d  # Apply keeps the window open
    if win.probe_thread is not None:  # a new override: the panel and the jumpers follow it
        _finish_probe(app, win)
    assert probed == [PORT]
    _close(app, win)


def test_removing_the_override_sends_minus_one(app, monkeypatch, fake_session):
    win = _window(app, monkeypatch)
    d = _open(app, win, fake_session, _config(override=3))
    d.override.setCurrentIndex(0)
    assert d.changes() == {"revision": -1}
    _close(app, win)


def test_a_board_without_calibration_has_no_reference_controls(app, monkeypatch, fake_session):
    win = _window(app, monkeypatch)
    d = _open(app, win, fake_session, _config(bandgap_adc=0))
    assert "fixed" in d.reference.text()
    assert not d.calibrate.isEnabled() and not d.reset.isEnabled()
    assert not d.measured.isEnabled()
    assert d.r1.isEnabled() and d.override.isEnabled()
    _close(app, win)


def test_calibrate_and_reset(app, monkeypatch, fake_session):
    from firestarter.api import CalibrationChange

    from firestarter_ui import dialogs

    win = _window(app, monkeypatch)
    d = _open(app, win, fake_session, _config())
    before = _config().calibration
    fake_session.results["calibrate"] = CalibrationChange(
        before, _config(bandgap_mv=1118).calibration, 1118
    )
    fake_session.results["hardware_config"] = _config(bandgap_mv=1118)
    d.measured.setValue(5.09)
    d.calibrate.click()
    _wait_idle(app, win)
    assert ("calibrate", PORT, (5.09,), {}) in fake_session.calls
    assert win.result_dialog is None
    assert any("Voltage reference calibrated" in t for t in _log(win, "ok"))
    assert d.reference.text() == "1118 mV"

    asked = []
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: asked.append(a) or True)
    fake_session.results["reset_calibration"] = CalibrationChange(
        _config(bandgap_mv=1118).calibration, None, 1100
    )
    fake_session.results["hardware_config"] = _config()
    d.reset.click()
    _wait_idle(app, win)
    assert asked and fake_session.calls[-2][0] == "reset_calibration"
    # FakeSession sends a warning notice: a result that is not OK opens the result dialog
    result = win.result_dialog.outcome
    assert result.level == "warn" and result.headline == "Voltage reference reset to nominal"
    assert "reset_calibration notice" in result.details
    assert d.reference.text() == "1100 mV (nominal)"
    _close(app, win)


def test_a_reset_that_is_not_confirmed_sends_nothing(app, monkeypatch, fake_session):
    from firestarter_ui import dialogs

    win = _window(app, monkeypatch)
    d = _open(app, win, fake_session, _config())
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: False)
    d.reset.click()
    _wait_idle(app, win)
    assert [c[0] for c in fake_session.calls] == ["hardware_config"]
    _close(app, win)


def test_a_refused_value_shows_the_refusal(app, monkeypatch, fake_session):
    from firestarter.api import RefusedError

    win = _window(app, monkeypatch)
    d = _open(app, win, fake_session, _config())
    fake_session.raises["set_hardware_config"] = RefusedError("R1 is outside the band.")
    d.r2.setValue(50000)
    d.ok.click()
    _wait_idle(app, win)
    result = win.result_dialog.outcome
    assert result.headline == "Board settings refused" and (
        "Reason",
        "R1 is outside the band.",
    ) in (result.facts)
    assert d.status.text() == "The last access failed."
    assert d.r2.value() == 50000  # the field keeps the value, to change it
    assert win.board_dialog is d  # OK closes only when the board stored the values
    _close(app, win)


def test_ok_writes_and_closes_when_stored(app, monkeypatch, fake_session):
    win = _window(app, monkeypatch)
    d = _open(app, win, fake_session, _config())
    d.r2.setValue(50000)
    fake_session.results["hardware_config"] = _config(r2=50000)
    d.ok.click()
    _wait_idle(app, win)
    assert fake_session.calls[1][3] == {"r2": 50000}
    assert win.board_dialog is None and win.result_dialog is None
    assert any("Board settings stored" in t for t in _log(win, "ok"))
    _close(app, win)


def test_ok_without_changes_only_closes(app, monkeypatch, fake_session):
    win = _window(app, monkeypatch)
    d = _open(app, win, fake_session, _config())
    assert d.ok.isEnabled()
    d.ok.click()
    app.processEvents()
    assert win.board_dialog is None
    assert [c[0] for c in fake_session.calls] == ["hardware_config"]
    _close(app, win)


def test_ok_keeps_the_window_when_the_board_did_not_store(app, monkeypatch, fake_session):
    win = _window(app, monkeypatch)
    d = _open(app, win, fake_session, _config())
    d.r2.setValue(50000)  # the read-back still says 44,000
    d.ok.click()
    _wait_idle(app, win)
    assert win.board_dialog is d
    assert win.result_dialog.outcome.headline == "The board did not store the settings"
    _close(app, win)


def test_a_board_that_cannot_be_read_leaves_the_fields_off(app, monkeypatch, fake_session):
    from firestarter.api import OperationFailedError

    win = _window(app, monkeypatch)
    fake_session.raises["hardware_config"] = OperationFailedError("no answer")
    win.open_board_settings()
    _wait_idle(app, win)
    d = win.board_dialog
    assert d.config is None
    assert not d.r1.isEnabled() and not d.apply.isEnabled() and not d.calibrate.isEnabled()
    assert win.result_dialog.outcome.level == "error"
    _close(app, win)
