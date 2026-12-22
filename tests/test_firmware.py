"""Firmware install and update: the release check, the Firmware dialog and the install, through
``FakeSession`` (no port is opened, nothing is downloaded)."""

import os
import threading
from dataclasses import replace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402
from test_ui import _bench, _finish_probe, _log, _wait_idle  # noqa: E402

PORT = "/dev/ttyACM0"  # a bench Uno with firmware 3.3.2


@pytest.fixture
def app():
    return QApplication.instance() or QApplication([])


def _release(version, channel, boards, published="2026-12-01T10:00:00+01:00"):
    return {
        "version": version,
        "tag": version,
        "channel": channel,
        "published": published,
        "boards": boards,
        "assets": {b: f"https://example.invalid/{version}/{b}.hex" for b in boards},
    }


RELEASES = [  # newest first, as Session.releases gives them
    _release("3.3.4b1", "prerelease", ["uno", "micropetal"]),
    _release("3.3.3", "stable", ["uno", "leonardo", "micropetal"]),
    _release("3.3.2", "stable", ["uno", "leonardo"]),
    _release("3.3.1", "stable", ["uno"]),
]


def _build(monkeypatch, ui_version, package_channel):
    from firestarter import api

    from firestarter_ui import firmware_check

    monkeypatch.setattr(firmware_check, "ui_version", lambda: ui_version)
    monkeypatch.setattr(api, "default_release_channel", lambda: package_channel)


@pytest.fixture
def stable_build(monkeypatch):
    """A stable UI on a stable package: it offers only stable firmware."""
    _build(monkeypatch, "3.3.0", "stable")


@pytest.fixture
def beta_build(monkeypatch):
    """A beta UI on a beta package: it offers the beta firmware too."""
    _build(monkeypatch, "3.3.0b2", "all")


def _uno(version="3.3.2", **kw):
    from firestarter_ui import programmers

    return programmers.Programmer(
        PORT,
        "Arduino Uno",
        status=programmers.READY,
        fw_version=version,
        fw_board="uno",
        name="Arduino Uno",
        usb_kind="uno",
        **kw,
    )


def _loader():
    from firestarter_ui import programmers

    return programmers.Programmer(
        programmers.LOADER_PORT,
        programmers.LOADER_NAME,
        status=programmers.LOADER,
        name=programmers.LOADER_NAME,
        usb_kind="py32-loader",
    )


def _items(d):
    return [d.tree.topLevelItem(i).text(0) for i in range(d.tree.topLevelItemCount())]


def _wait_releases(app, win):
    deadline = threading.Event()
    for _ in range(250):
        app.processEvents()
        if win.release_check is None:
            break
        deadline.wait(0.02)
    app.processEvents()
    assert win.release_check is None


def _window(app, monkeypatch, fake_session, releases=RELEASES):
    from firestarter_ui.app import MainWindow

    _bench(monkeypatch)
    fake_session.results["releases"] = releases
    win = MainWindow()
    win.settings.remove("port")
    win._refresh_ports()
    _finish_probe(app, win)
    _wait_releases(app, win)
    win.port.setCurrentIndex(win.port.findData(PORT))
    return win


def _close(app, win):
    if win.firmware_dialog is not None:
        win.firmware_dialog.set_busy(False)
        win.firmware_dialog.reject()
    if win.result_dialog is not None:
        win.result_dialog.close()
    app.processEvents()
    win.settings.remove("port")
    win.close()


# ---- the dialog ---------------------------------------------------------------


def test_install_action_is_named_after_its_effect():
    from firestarter_ui.firmware_dialog import install_action

    assert install_action("3.3.3", None) == ("Install 3.3.3", False)
    assert install_action("3.3.3", "3.3.2") == ("Update to 3.3.3", False)
    assert install_action("3.3.3", "3.3.3b2") == ("Update to 3.3.3", False)
    assert install_action("3.3.2", "3.3.2") == ("Reinstall 3.3.2", True)
    assert install_action("3.3.1", "3.3.2") == ("Downgrade to 3.3.1", True)


@pytest.mark.parametrize(
    ("version", "package_channel", "allowed"),
    [
        ("3.3.0b2", "all", True),
        ("3.3.0rc1", "all", True),
        ("3.3.1.dev4+g1a2b3c4", "all", True),  # a checkout between tags
        (None, "all", True),  # a source checkout that was never installed
        ("3.3.0", "all", False),
        ("3.3.1.post1", "all", False),
        ("not a version", "all", False),  # unreadable: stable, so no beta by mistake
        ("3.3.0b2", "stable", False),  # a stable package refuses beta firmware
        (None, "stable", False),
    ],
)
def test_beta_firmware_needs_a_beta_ui_and_a_beta_package(
    monkeypatch, version, package_channel, allowed
):
    from firestarter_ui import firmware_check

    _build(monkeypatch, version, package_channel)
    assert firmware_check.betas_allowed() is allowed


def test_a_beta_is_told_by_its_version_not_its_release_flag(app, stable_build):
    from firestarter_ui import firmware_check
    from firestarter_ui.firmware_dialog import FirmwareDialog

    flags_wrong = [
        _release("3.3.4b1", "stable", ["uno"]),  # the pre-release flag was cleared
        _release("3.3.3", "prerelease", ["uno"]),  # a stable tag flagged pre-release
    ]
    assert firmware_check.is_beta("3.3.4b1") and not firmware_check.is_beta("3.3.3")
    assert firmware_check.is_beta("garbage")  # unreadable: a stable UI does not offer it
    d = FirmwareDialog(_uno())
    d.set_releases(flags_wrong)
    rows = [
        [d.tree.topLevelItem(i).text(c) for c in (0, 1)] for i in range(d.tree.topLevelItemCount())
    ]
    assert rows == [["3.3.3", "Stable"]]
    assert firmware_check.update_for(_uno(), flags_wrong, betas=True)["version"] == "3.3.3"
    d.deleteLater()


def test_a_beta_ui_lists_the_betas_and_selects_the_newest(app, beta_build):
    from firestarter_ui.firmware_dialog import FirmwareDialog

    d = FirmwareDialog(_uno())
    assert d.status.text() == "Reading the releases…" and not d.install.isEnabled()
    d.set_releases(RELEASES)
    assert not d.betas.isHidden() and d.betas.isChecked()
    assert _items(d) == ["3.3.4b1", "3.3.3", "3.3.2 (installed)", "3.3.1"]
    assert d.selected() == "3.3.4b1" and d.install.text() == "Update to 3.3.4b1"
    d.tree.setCurrentItem(d.tree.topLevelItem(1))
    d.betas.setChecked(False)
    assert _items(d) == ["3.3.3", "3.3.2 (installed)", "3.3.1"]
    assert d.selected() == "3.3.3"  # the choice stays when the list changes
    emitted = []
    d.install_requested.connect(lambda v, f: emitted.append((v, f)))
    d.tree.setCurrentItem(d.tree.topLevelItem(1))
    assert d.install.text() == "Reinstall 3.3.2"
    d.install.click()
    d.tree.setCurrentItem(d.tree.topLevelItem(2))
    assert d.install.text() == "Downgrade to 3.3.1"
    d.install.click()
    assert emitted == [("3.3.2", True), ("3.3.1", True)]
    d.deleteLater()


def test_a_stable_ui_offers_only_stable_firmware(app, stable_build):
    from firestarter_ui.firmware_dialog import FirmwareDialog

    d = FirmwareDialog(_uno())
    d.set_releases(RELEASES)
    assert d.betas.isHidden()
    assert _items(d) == ["3.3.3", "3.3.2 (installed)", "3.3.1"]
    assert d.selected() == "3.3.3" and d.install.text() == "Update to 3.3.3"
    d.betas.setChecked(True)  # no way to list the betas, even so
    assert _items(d) == ["3.3.3", "3.3.2 (installed)", "3.3.1"]
    d.deleteLater()


def test_a_stable_ui_with_beta_firmware_offers_the_stable_release(app, stable_build):
    from firestarter_ui.firmware_dialog import FirmwareDialog

    d = FirmwareDialog(_uno("3.3.4b1"))
    d.set_releases(RELEASES)
    assert _items(d)[0] == "3.3.3"
    assert d.install.text() == "Downgrade to 3.3.3"
    d.deleteLater()


def test_a_loader_board_is_offered_the_micropetal_releases(app, stable_build):
    from firestarter_ui.firmware_dialog import FirmwareDialog

    d = FirmwareDialog(_loader())
    d.set_releases(RELEASES)
    assert _items(d) == ["3.3.3"]  # 3.3.2 and 3.3.1 have no micropetal build
    assert d.install.text() == "Install 3.3.3"
    assert d.action() == ("Install 3.3.3", False)
    d.deleteLater()


def test_the_dialog_says_when_the_releases_cannot_be_read(app):
    from firestarter_ui.firmware_dialog import FirmwareDialog

    d = FirmwareDialog(_uno())
    d.set_releases_failed("no network")
    assert "no network" in d.status.text()
    assert _items(d) == [] and not d.install.isEnabled()
    d.deleteLater()


def test_the_dialog_cannot_be_closed_while_it_installs(app, stable_build):
    from firestarter_ui.firmware_dialog import BUSY_TEXT, FirmwareDialog

    d = FirmwareDialog(_uno())
    d.set_releases(RELEASES)
    d.show()
    d.set_busy(True)
    assert d.status.text() == BUSY_TEXT and d.progress.isVisibleTo(d)
    assert not d.install.isEnabled() and not d.close_btn.isEnabled()
    d.reject()
    d.close()
    assert d.isVisible()
    d.set_busy(False)
    d.reject()
    assert not d.isVisible()
    d.deleteLater()


# ---- the install question -----------------------------------------------------


@pytest.mark.parametrize(
    ("board", "usb_kind", "empty_socket"),
    [
        ("uno", "uno", True),
        ("uno328pb", "serial-bridge", True),
        ("leonardo", "leonardo", False),
        ("micropetal", "firestarter", False),
        (None, "uno", True),  # a blank Uno
        (None, "serial-bridge", True),  # a blank 328PB board: treated as an Uno
        (None, "leonardo", False),  # a blank Leonardo
    ],
)
def test_the_question_asks_for_an_empty_socket_on_the_uno_class_boards(
    app, monkeypatch, board, usb_kind, empty_socket
):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    p = replace(_uno(None if board is None else "3.3.2"), fw_board=board, usb_kind=usb_kind)
    text = win.install_question(p, "3.3.3")
    assert text.startswith("Install firmware 3.3.3 on Arduino Uno?")
    assert "Do not unplug" in text
    assert ("ZIF socket" in text) is empty_socket
    assert "ZIF socket" not in win.install_question(_loader(), "3.3.3")
    win.close()


# ---- the window -----------------------------------------------------------------


def test_the_panel_shows_an_available_update(app, monkeypatch, fake_session, stable_build):
    win = _window(app, monkeypatch, fake_session)
    # All releases are read, and filtered by version. (An earlier test's window can read too.)
    assert fake_session.release_reads
    assert all(kw == {"channel": "all"} for kw in fake_session.release_reads)
    assert win.prog_card.facts()["Firmware"] == "3.3.2 · 3.3.3 available"
    assert any("firmware 3.3.3 is available" in t for t in _log(win, "info"))
    assert [c[0] for c in fake_session.calls] == []  # no port opened for it
    _close(app, win)


def test_a_beta_ui_marks_a_beta_update(app, monkeypatch, fake_session, beta_build):
    win = _window(app, monkeypatch, fake_session)
    assert all(kw == {"channel": "all"} for kw in fake_session.release_reads)
    assert win.prog_card.facts()["Firmware"] == "3.3.2 · 3.3.4b1 available"
    _close(app, win)


@pytest.mark.parametrize(("ui", "package"), [("3.3.0", "stable"), ("3.3.0b2", "stable")])
def test_beta_firmware_is_refused_with_a_message(app, monkeypatch, fake_session, ui, package):
    from firestarter_ui import dialogs

    _build(monkeypatch, ui, package)
    win = _window(app, monkeypatch, fake_session)
    assert win.prog_card.facts()["Firmware"] == "3.3.2 · 3.3.3 available"  # no beta mark
    asked, warned = [], []
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **kw: asked.append(a) or True)
    monkeypatch.setattr(dialogs, "warn", lambda _p, title, text: warned.append(text))
    win.open_firmware()
    assert "3.3.4b1" not in _items(win.firmware_dialog)
    win._fw_install("3.3.4b1", False)  # the dialog never offers it; the window refuses it too
    assert asked == [] and win.worker is None
    assert warned == ["Firmware 3.3.4b1 is a beta. This UI installs stable firmware only."]
    assert warned[0] in _log(win, "warn")
    _close(app, win)


def test_a_failed_release_check_shows_nothing(app, monkeypatch, fake_session, stable_build):
    from firestarter.api import OperationFailedError

    fake_session.raises["releases"] = OperationFailedError("no network", operation="releases")
    win = _window(app, monkeypatch, fake_session)
    assert win.prog_card.facts()["Firmware"] == "3.3.2"
    assert win.releases is None
    assert any("not read: no network" in t for t in _log(win, "debug"))
    assert not _log(win, "warn")[1:]  # only the CH340 board without firmware warns
    _close(app, win)


def test_firmware_is_offered_for_every_board_but_not_while_probing(app, monkeypatch, fake_session):
    win = _window(app, monkeypatch, fake_session)
    assert win.fw_btn.isEnabled() and win.fw_act.isEnabled()
    win.port.setCurrentIndex(win.port.findData("/dev/ttyUSB0"))  # no Firestarter firmware
    win._set_enabled()
    assert win.fw_btn.isEnabled() and not win.board_btn.isEnabled()
    win._refresh_ports()
    assert win.probing() and not win.fw_btn.isEnabled()
    _finish_probe(app, win)
    _wait_releases(app, win)
    _close(app, win)


def test_install_runs_update_firmware_and_lists_the_ports_again(
    app, monkeypatch, fake_session, stable_build
):
    from firestarter.api import FirmwareUpdate

    from firestarter_ui import app as app_module
    from firestarter_ui import dialogs, programmers

    win = _window(app, monkeypatch, fake_session)
    asked = []
    monkeypatch.setattr(dialogs, "confirm", lambda _p, _t, text, **kw: asked.append(text) or True)
    monkeypatch.setattr(app_module, "RESTART_MS", 0)
    discovered = []
    discover = programmers.discover
    monkeypatch.setattr(programmers, "discover", lambda: discovered.append(1) or discover())
    fake_session.questions = ["Download avrdude 8.3 now?"]
    fake_session.results["update_firmware"] = FirmwareUpdate(
        "installed", "3.3.2", "3.3.3", "uno", PORT
    )
    win.open_firmware()
    d = win.firmware_dialog
    assert d is not None and d.selected() == "3.3.3"
    d.install.click()
    assert d.is_busy() and not win.cancel_btn.isEnabled()  # an install must not be stopped
    _wait_idle(app, win)

    assert "ZIF socket" in asked[0]  # the Uno: an empty socket
    assert asked[1] == "Download avrdude 8.3 now?"  # the API's question, from the worker
    assert fake_session.answers == [True]
    (call,) = [c for c in fake_session.calls if c[0] == "update_firmware"]
    _, port, _, kw = call
    assert port == PORT
    assert (kw["install"], kw["version"], kw["force"], kw["board"]) == (True, "3.3.3", False, None)
    assert win.firmware_dialog is None  # installed: the result takes its place
    assert win.result_dialog is not None
    assert win.result_dialog.outcome.headline == "Firmware 3.3.3 installed"
    for _ in range(5):
        app.processEvents()
    assert discovered  # the board restarted: the ports are listed and probed again
    if win.probe_thread is not None:
        _finish_probe(app, win)
    _wait_releases(app, win)
    _close(app, win)


def test_a_cancelled_question_installs_nothing(app, monkeypatch, fake_session, stable_build):
    from firestarter_ui import dialogs

    win = _window(app, monkeypatch, fake_session)
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **kw: False)
    win.open_firmware()
    win.firmware_dialog.install.click()
    assert win.worker is None
    assert not [c for c in fake_session.calls if c[0] == "update_firmware"]
    _close(app, win)


def test_the_loader_board_installs_the_micropetal_firmware(
    app, monkeypatch, fake_session, stable_build
):
    from firestarter.api import FirmwareUpdate
    from firestarter.usb_boards import Target

    from firestarter_ui import dialogs, programmers
    from firestarter_ui.app import MainWindow

    monkeypatch.setattr(programmers, "discover", lambda: [_loader()])
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **kw: True)
    fake_session.results["releases"] = RELEASES
    fake_session.results["update_firmware"] = FirmwareUpdate(
        "failed", None, "3.3.3", "micropetal", None, "The HID write failed"
    )
    win = MainWindow()
    win._load_chips()
    win.set_chip(next(c for c in win.chips if c.part == "W27C512"))
    win._refresh_ports()
    _finish_probe(app, win)
    _wait_releases(app, win)
    assert win.current_programmer().is_loader
    assert not [c for c in fake_session.calls if c[0] == "identify"]  # not probed
    assert not any(b.isEnabled() for b in win.btns.values())  # no chip operations
    assert win.fw_btn.isEnabled()
    assert win.prog_card.sub.text() == "PY32 ROM loader (USB)"

    win.open_firmware()
    win.firmware_dialog.install.click()
    _wait_idle(app, win)
    (call,) = [c for c in fake_session.calls if c[0] == "update_firmware"]
    _, port, _, kw = call
    assert port is None and kw["board"] == "micropetal"
    targets = [Target("/dev/ttyACM5", "uno", "Arduino Uno"), Target(None, "py32-loader", "x")]
    assert kw["choose"]("Which board?", targets, None) is targets[1]
    assert win.firmware_dialog is not None  # not installed: the dialog stays
    assert not win.firmware_dialog.is_busy()
    assert win.result_dialog.outcome.level == "error"
    assert win.settings.value("port") != programmers.LOADER_PORT
    _close(app, win)


def test_asker_answers_from_a_worker_thread(app):
    from PySide6.QtCore import QDeadlineTimer, QEventLoop

    from firestarter_ui import worker

    asked = []
    asker = worker.Asker(lambda q: asked.append(q) or q.startswith("yes"))
    answers = []
    t = threading.Thread(target=lambda: answers.extend([asker("yes?"), asker("no?")]))
    t.start()
    deadline = QDeadlineTimer(5000)
    while t.is_alive() and not deadline.hasExpired():
        app.processEvents(QEventLoop.AllEvents, 20)
    t.join(1)
    assert answers == [True, False] and asked == ["yes?", "no?"]
    assert asker("yes, from the GUI thread") is True  # asked directly, no signal
    asker.deleteLater()
