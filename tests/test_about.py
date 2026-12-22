"""The About dialog: the versions and the firmware channel, and Copy."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402


@pytest.fixture
def app():
    return QApplication.instance() or QApplication([])


def test_about_shows_the_versions_and_the_firmware_channel(app, monkeypatch):
    import firestarter
    from firestarter import api

    from firestarter_ui import about, firmware_check

    monkeypatch.setattr(firmware_check, "ui_version", lambda: "3.3.0b2")
    monkeypatch.setattr(api, "default_release_channel", lambda: "all")
    d = about.AboutDialog()
    assert list(d.values) == [
        "Firestarter UI",
        "Firestarter",
        "Firmware offered",
        "Python",
        "Qt",
        "System",
    ]  # no programmer: About is about the software
    assert d.values["Firestarter UI"].text() == "3.3.0b2"
    assert d.values["Firestarter"].text() == firestarter.__version__
    assert d.values["Firmware offered"].text() == "stable and beta"
    assert "/wiki" in d.links.text()
    d.copy.click()
    copied = QApplication.clipboard().text()
    assert copied == about.text()
    assert copied.splitlines()[0] == "Firestarter UI: 3.3.0b2"
    assert d.copy.text() == "Copied"
    d.deleteLater()


def test_about_a_stable_ui_and_a_checkout(app, monkeypatch):
    from firestarter import api

    from firestarter_ui import about, firmware_check

    monkeypatch.setattr(api, "default_release_channel", lambda: "all")
    monkeypatch.setattr(firmware_check, "ui_version", lambda: "3.3.0")
    assert dict(about.facts())["Firmware offered"] == "stable only"
    monkeypatch.setattr(firmware_check, "ui_version", lambda: "3.3.0b2")
    monkeypatch.setattr(api, "default_release_channel", lambda: "stable")
    assert dict(about.facts())["Firmware offered"] == "stable only"  # a stable package
    monkeypatch.setattr(firmware_check, "ui_version", lambda: None)
    assert dict(about.facts())["Firestarter UI"] == about.DEV_VERSION


def test_help_menu_opens_about(app):
    from firestarter_ui.about import AboutDialog
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    (menu,) = [a.menu() for a in win.menuBar().actions() if a.text() == "&Help"]
    (action,) = menu.actions()
    assert action.text() == "About Firestarter…"
    action.trigger()
    app.processEvents()
    (d,) = win.findChildren(AboutDialog)
    assert d.isVisible()
    d.accept()
    win.close()


def test_copy_then_close_leaves_no_timer_on_a_deleted_button(app, monkeypatch, capfd):
    from PySide6.QtCore import QCoreApplication, QDeadlineTimer, QEvent, QEventLoop

    from firestarter_ui import about

    monkeypatch.setattr(about, "COPIED_MS", 10)
    d = about.AboutDialog()
    d.copy.click()
    d.close()
    d.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
    deadline = QDeadlineTimer(100)
    while not deadline.hasExpired():
        app.processEvents(QEventLoop.AllEvents, 10)
    assert "already deleted" not in capfd.readouterr().err
