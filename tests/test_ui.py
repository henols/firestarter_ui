"""Smoke tests for the optional desktop GUI. Skipped when PySide6 is absent."""

import os

import pytest

pytest.importorskip("PySide6.QtWidgets")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt  # noqa: E402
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


def test_main_window_pin_layout(app, monkeypatch):
    from firestarter_ui import pin_layout
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win._load_chips()
    win.set_chip(None)
    win.open_chip_search()
    win.picker.search.setText("W27C512")
    win.picker.accept()
    assert not win.picker.isVisible()
    assert win.current_chip() is not None
    assert win.info_btn.isEnabled()
    assert win.info_act.isEnabled()
    assert win.info_btn.text() == "Pin layout"
    shown = []
    monkeypatch.setattr(
        pin_layout,
        "show_pin_layout",
        lambda chip, parent: shown.append(chip) or object(),
    )
    win.show_pin_layout()
    assert shown == [win.current_chip()]
    win.close()


def test_chip_search_opens_only_from_the_button(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win._load_chips()
    win.show()
    assert win.picker is not None
    assert not win.picker.isVisible()
    win.search_btn.click()
    assert win.picker.isVisible()
    win.picker.reject()
    assert not win.picker.isVisible()
    win.close()


def test_chip_search_cancel_keeps_the_chip(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win._load_chips()
    win.open_chip_search()
    win.picker.search.setText("W27C512")
    win.picker.accept()
    chosen = win.current_chip()
    win.open_chip_search()
    win.picker.search.setText("27C256")
    win.picker.reject()
    assert win.current_chip() == chosen
    win.close()


def test_chip_search_shows_the_selected_chip_without_a_vpp_column(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win._load_chips()
    picker = win.picker
    headers = [picker.proxy.headerData(i, Qt.Horizontal) for i in range(picker.proxy.columnCount())]
    assert "VPP" not in headers
    picker.search.setText("W27C512")
    assert picker.card.chip() == picker.chip()
    assert picker.card.title.text() == picker.chip().part
    picker.search.setText("no such chip at all")
    assert picker.chip() is None
    assert picker.card.chip() is None
    win.close()


def test_chip_search_selects_the_top_match(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win._load_chips()
    picker = win.picker
    picker.open_for(None)
    picker.search.setText("w27c")
    top = picker.model.chip_at(picker.proxy.mapToSource(picker.proxy.index(0, 0)).row())
    assert picker.chip() == top
    picker.reject()
    win.close()


def test_protocol_name_is_readable():
    pytest.importorskip("firestarter.protocols")  # in the CLI from 3.3.1
    from firestarter_ui.chips import protocol_name

    assert protocol_name(0x07) == "EPROM 28-pin"
    assert protocol_name(0x06) == "Flash NOR unlock"
    assert protocol_name(0x99) == "0x99"


def test_chip_card_shows_a_dash_for_no_vpp_and_draws_the_package(app):
    from firestarter_ui.chip_card import NO_VALUE, ChipCard
    from firestarter_ui.chips import protocol_name

    chips = {c.cli_name: c for c in load_chips()}
    chip = next(c for c in chips.values() if c.vpp_mv == 0 and c.part == "AM29F040")
    card = ChipCard("hint", columns=2, vertical=True)
    card.show_chip(chip)
    texts = [card.grid.itemAt(i).widget().text() for i in range(card.grid.count())]
    assert f"<b>{NO_VALUE}</b>" in texts
    assert "<b>none</b>" not in texts
    assert f"<b>{protocol_name(chip.protocol)}</b>" in texts
    assert "Pinout" not in texts
    assert card.pinout is not None
    assert card.pinout.model["pin_count"] == 32
    flat = ChipCard("hint", columns=5)
    flat.show_chip(chip)
    assert flat.pinout is None
    card.show_chip(None)
    assert card.pinout is None


def test_chip_search_panels_have_the_same_size(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win._load_chips()
    win.show()
    win.open_chip_search()
    app.processEvents()
    table, side = win.picker.table, win.picker.side
    assert abs(table.width() - side.width()) <= 1
    assert abs(table.height() - side.height()) <= 1
    assert table.geometry().bottom() == side.geometry().bottom()
    win.picker.reject()
    win.close()


def test_compare_view_shows_the_reference_beside_the_buffer(app):
    from firestarter_ui.hexview import CompareView

    view = CompareView()
    view.show()
    view.left.set_data(bytes(range(64)))
    view.buffer_changed("buf.bin")
    assert view.right_pane.isHidden()
    ref = bytearray(range(64))
    ref[3] = 0xEE
    view.set_reference(bytes(ref), "ref.bin")
    assert not view.right_pane.isHidden()
    assert view.right.data() == bytes(ref)
    assert view.diff_offsets() == [3]
    assert "1 difference" in view.right_header.text()
    view.close_btn.click()
    assert view.right_pane.isHidden()
    assert not view.has_reference()
    assert view.diff_offsets() == []


def test_compare_view_next_diff_reaches_the_longer_reference_and_wraps(app):
    from firestarter_ui.hexview import CompareView

    view = CompareView()
    view.left.set_data(b"\x00" * 16)
    view.buffer_changed()
    ref = bytearray(20)
    ref[2] = 1
    view.set_reference(bytes(ref), "ref.bin")
    assert view.diff_offsets() == [2, 16, 17, 18, 19]
    seen = [view.next_diff(True) for _ in range(6)]
    assert seen == [2, 16, 17, 18, 19, 2]  # the old view stopped at 15 and never wrapped
    assert view.right.cursor()[1] == 2
    assert [view.next_diff(False) for _ in range(2)] == [19, 18]


def test_compare_view_finds_a_difference_at_offset_zero(app):
    from firestarter_ui.hexview import CompareView

    view = CompareView()
    view.left.set_data(b"\x01\x00\x00")
    view.buffer_changed()
    view.set_reference(b"\x00\x00\x00", "ref.bin")
    assert view.next_diff(True) == 0


def test_compare_view_without_differences(app):
    from firestarter_ui.hexview import CompareView

    view = CompareView()
    assert view.next_diff(True) is None
    view.left.set_data(b"abc")
    view.buffer_changed()
    view.set_reference(b"abc", "same.bin")
    assert view.next_diff(True) is None
    assert "no differences" in view.right_header.text()


def test_compare_view_keeps_scroll_and_cursor_in_step(app):
    from firestarter_ui.hexview import CompareView

    view = CompareView()
    view.resize(1200, 300)
    view.show()
    data = bytes(4096)
    view.left.set_data(data)
    view.buffer_changed()
    view.set_reference(data, "ref.bin")
    app.processEvents()
    view.left.verticalScrollBar().setValue(40)
    assert view.right.verticalScrollBar().value() == 40
    view.right.set_selection(100, 120)
    assert view.left.cursor() == (100, 120)


def test_compare_view_follows_a_new_buffer(app):
    from firestarter_ui.hexview import CompareView

    view = CompareView()
    view.left.set_data(b"abcd")
    view.buffer_changed()
    view.set_reference(b"abcd", "ref.bin")
    assert view.diff_offsets() == []
    view.left.set_data(b"abXd")
    view.buffer_changed("read")
    assert view.diff_offsets() == [2]
    assert view.right.diff_offsets() == [2]
    assert view.left_header.text() == "Buffer: read"


def test_main_window_diff_buttons_and_messages(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    assert all(not b.isEnabled() for b in win.diff_btns)
    win._jump_diff(True)
    assert "Compare" in win.statusBar().currentMessage()
    win.hex.set_data(b"\x00\x01\x02")
    win.compare.buffer_changed("buf")
    win.compare.set_reference(b"\x00\x09\x02", "ref.bin")
    assert all(b.isEnabled() for b in win.diff_btns)
    win._jump_diff(True)
    assert win.statusBar().currentMessage() == "Difference 1 of 1 at 0x1"
    assert "compare 0x09" in win.pos_label.text()
    win.compare.set_reference(None)
    assert all(not b.isEnabled() for b in win.diff_btns)
    win.close()


def test_compare_view_rows_stay_aligned_with_a_longer_reference(app):
    from firestarter_ui.hexview import CompareView

    view = CompareView()
    view.resize(1200, 300)
    view.show()
    view.left.set_data(bytes(2048))
    view.buffer_changed()
    view.set_reference(bytes(2048) + b"EXTRA", "ref.bin")
    app.processEvents()
    for _ in range(2):
        view.next_diff(True)
    left, right = view.left.verticalScrollBar(), view.right.verticalScrollBar()
    assert left.maximum() == right.maximum()
    assert left.value() == right.value()


def test_closing_the_comparison_keeps_the_place_and_clears_the_status(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win.show()
    data = bytes(8192)
    win.hex.set_data(data)
    win.compare.buffer_changed("buf")
    ref = bytearray(data)
    ref[6000] = 1
    win.compare.set_reference(bytes(ref), "ref.bin")
    app.processEvents()
    win._jump_diff(True)
    top = win.hex.verticalScrollBar().value()
    assert top > 0
    win.compare.close_btn.click()
    assert win.hex.verticalScrollBar().value() == top
    assert win.statusBar().currentMessage() == ""
    assert "compare" not in win.pos_label.text()
    win.close()


def test_force_is_a_check_box_that_adds_the_flag(app):
    from PySide6.QtWidgets import QCheckBox

    from firestarter_ui.app import MainWindow

    win = MainWindow()
    assert isinstance(win.force, QCheckBox)
    assert "--force" not in win._args("read", "x")
    win.force.setChecked(True)
    assert win._args("read", "x") == ["read", "x", "--force"]
    win.close()


def test_pin_layout_button_sits_next_to_search(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    head = win.card.head
    widgets = [head.itemAt(i).widget() for i in range(head.count())]
    i, j = widgets.index(win.info_btn), widgets.index(win.search_btn)
    assert abs(i - j) == 1
    win.close()


def _bench(monkeypatch, saved_port=None):
    """Three boards: two Unos with firmware and a CH340 board without; probe without hardware."""
    from dataclasses import replace

    from firestarter_ui import programmers
    from firestarter_ui.programmers import Programmer

    found = [
        Programmer("/dev/ttyACM0", "Arduino Uno", serial="A"),
        Programmer("/dev/ttyACM1", "Arduino Uno", serial="B"),
        Programmer("/dev/ttyUSB0", "USB serial board (CH340)"),
    ]

    def fake_probe(p):
        if p.port == "/dev/ttyUSB0":
            return replace(p, status=programmers.NO_FIRMWARE, detail="no response")
        return replace(
            p,
            status=programmers.READY,
            fw_version="3.3.2",
            fw_board="uno",
            hw_revision="Rev 2.1 (override), Detected HW: Rev 2.0-class",
        )

    monkeypatch.setattr(programmers, "discover", lambda: programmers.number_duplicates(found))
    monkeypatch.setattr(programmers, "probe", fake_probe)


def _finish_probe(app, win):
    assert win.probe_thread is not None
    win.probe_thread.wait(5000)
    for _ in range(5):
        app.processEvents()
    assert win.probe_thread is None


def test_programmer_list_names_numbers_and_marks(app, monkeypatch):
    from firestarter_ui.app import MainWindow

    _bench(monkeypatch)
    win = MainWindow()
    win.settings.remove("port")
    win._refresh_ports()
    assert not win.refresh_btn.isEnabled()  # busy while probing
    assert win.prog_card.facts()["Status"] == "Probing…"
    _finish_probe(app, win)
    items = [win.port.itemText(i) for i in range(win.port.count())]
    assert items == [
        "Arduino Uno 1",
        "Arduino Uno 2",
        "USB serial board (CH340) — no Firestarter firmware",
    ]
    assert win.refresh_btn.isEnabled()
    assert win.current_programmer().port == "/dev/ttyACM0"
    assert win.prog_card.title.text() == "Arduino Uno 1"
    assert win.prog_card.sub.text() == "/dev/ttyACM0"  # only the port under the name
    facts = win.prog_card.facts()
    assert facts["Firmware"] == "3.3.2"
    assert facts["Hardware"] == "Rev 2.1 (override)"
    assert facts["Detected"] == "Rev 2.0-class"
    assert facts["Status"] == "Ready"
    win.close()


def test_programmer_list_restores_the_saved_port(app, monkeypatch):
    from firestarter_ui.app import MainWindow

    _bench(monkeypatch)
    win = MainWindow()
    win.settings.setValue("port", "/dev/ttyACM1")
    win._refresh_ports()
    _finish_probe(app, win)
    assert win.current_programmer().name == "Arduino Uno 2"
    win.settings.remove("port")
    win.close()


def test_a_saved_board_without_firmware_gives_way_to_a_programmer(app, monkeypatch):
    from firestarter_ui.app import MainWindow

    _bench(monkeypatch)
    win = MainWindow()
    win.settings.setValue("port", "/dev/ttyUSB0")
    win._refresh_ports()
    _finish_probe(app, win)
    assert win.current_programmer().port == "/dev/ttyACM0"
    win.settings.remove("port")
    win.close()


def test_no_programmer_found(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win._refresh_ports()
    assert win.probe_thread is None
    assert win.port.count() == 0
    assert win.prog_card.title.text() == "No programmer found"
    win.close()


def test_chip_operations_wait_for_the_probe(app, monkeypatch):
    from firestarter_ui.app import MainWindow

    _bench(monkeypatch)
    win = MainWindow()
    win._load_chips()
    win.open_chip_search()
    win.picker.search.setText("W27C512")
    win.picker.accept()
    win._refresh_ports()
    assert not win.btns["read"].isEnabled()
    _finish_probe(app, win)
    assert win.btns["read"].isEnabled()
    win.close()
