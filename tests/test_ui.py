"""Smoke tests for the optional desktop GUI. Skipped when PySide6 is absent."""

import os

import pytest

pytest.importorskip("PySide6.QtWidgets")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from firestarter_ui.chips import ChipFilter, ChipModel, load_chips  # noqa: E402
from firestarter_ui.hexview import HexView  # noqa: E402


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


def _key(view, key, text="", mods=None):
    from PySide6.QtCore import QEvent
    from PySide6.QtGui import QKeyEvent

    mods = Qt.NoModifier if mods is None else mods
    view.keyPressEvent(QKeyEvent(QEvent.KeyPress, key, mods, text))


def test_hexview_typing_hex_digits_edits_one_byte_per_undo_step(app):
    view = HexView()
    view.set_data(bytes(4))
    edits = []
    view.data_edited.connect(lambda: edits.append(1))
    _key(view, Qt.Key_A, "a")
    assert view.data() == b"\xa0\x00\x00\x00"
    assert view.cursor() == (0, 0)  # the second digit goes to the same byte
    _key(view, Qt.Key_5, "5")
    assert view.data() == b"\xa5\x00\x00\x00"
    assert view.cursor() == (1, 1)
    _key(view, Qt.Key_F, "F")
    _key(view, Qt.Key_F, "f")
    assert view.data() == b"\xa5\xff\x00\x00"
    assert view.undo_stack.count() == 2
    assert edits
    view.undo_stack.undo()
    assert view.data() == b"\xa5\x00\x00\x00"
    view.undo_stack.undo()
    assert view.data() == bytes(4)
    assert view.undo_stack.isClean()
    view.undo_stack.redo()
    assert view.data() == b"\xa5\x00\x00\x00"


def test_hexview_read_only_blocks_undo_and_keeps_a_half_typed_byte(app):
    view = HexView()
    view.set_data(bytes(2))
    _key(view, Qt.Key_A, "a")
    view.set_read_only(False)  # no change of state: the first digit stays
    _key(view, Qt.Key_5, "5")
    assert view.data() == b"\xa5\x00"
    view.set_read_only(True)
    view.undo()
    assert view.data() == b"\xa5\x00"
    view.set_read_only(False)
    view.undo()
    assert view.data() == bytes(2)
    view.set_read_only(True)
    view.redo()
    assert view.data() == bytes(2)
    view.set_read_only(False)
    view.redo()
    assert view.data() == b"\xa5\x00"


def test_hexview_ignores_keys_that_are_not_data(app):
    view = HexView()
    view.set_data(bytes(4))
    _key(view, Qt.Key_G, "g")  # not a hex digit
    _key(view, Qt.Key_A, "a", Qt.ControlModifier)
    assert view.data() == bytes(4)
    view.select_range(0, 1)
    _key(view, Qt.Key_C, "", Qt.ControlModifier)  # Copy
    assert QApplication.clipboard().text() == "00 00"
    assert view.undo_stack.count() == 0


def test_hexview_ascii_column_and_tab(app):
    view = HexView()
    view.set_data(bytes(4))
    _key(view, Qt.Key_Tab)
    assert view.column() == "ascii"
    _key(view, Qt.Key_H, "H")
    _key(view, Qt.Key_I, "i")
    assert view.data() == b"Hi\x00\x00"
    assert view.undo_stack.count() == 2
    _key(view, Qt.Key_Tab)
    assert view.column() == "hex"


def test_hexview_arrow_key_ends_a_half_typed_byte(app):
    view = HexView()
    view.set_data(bytes(4))
    _key(view, Qt.Key_7, "7")
    _key(view, Qt.Key_Right)
    _key(view, Qt.Key_1, "1")
    _key(view, Qt.Key_2, "2")
    assert view.data() == b"\x70\x12\x00\x00"
    assert view.undo_stack.count() == 2


def test_hexview_fill_and_paste(app):
    view = HexView()
    view.set_data(bytes(8))
    view.select_range(1, 5)
    assert view.fill(b"\xde\xad")
    assert view.data() == b"\x00\xde\xad\xde\xad\xde\x00\x00"
    assert view.selection() == (1, 5)
    view.select_range(6, 6)
    assert view.paste("0x11 22 33")  # one byte selected: up to the end of the buffer
    assert view.data()[6:] == b"\x11\x22"
    view.select_range(0, 1)
    assert view.paste("aabbcc")  # the selection limits the length
    assert view.data()[:3] == b"\xaa\xbb\xad"
    with pytest.raises(ValueError):
        view.paste("xyz")
    view.set_column("ascii")
    view.select_range(2, 2)
    assert view.paste("OK")
    assert view.data()[2:4] == b"OK"
    with pytest.raises(ValueError):
        view.paste("é")
    assert len(view.data()) == 8
    assert view.undo_stack.count() == 4
    for _ in range(4):
        view.undo_stack.undo()
    assert view.data() == bytes(8)


def test_hexview_read_only_takes_no_edits(app):
    view = HexView()
    view.set_data(bytes(4))
    view.set_read_only(True)
    _key(view, Qt.Key_A, "a")
    assert not view.fill(b"\xff")
    assert not view.paste("ff")
    assert view.data() == bytes(4)
    assert not HexView().editable()  # no data


def test_compare_view_counts_the_differences_after_an_edit(app):
    from firestarter_ui.hexview import CompareView

    view = CompareView()
    view.left.set_data(bytes(4))
    view.buffer_changed("buf.bin")
    view.set_reference(b"\x00\x01\x00\x00", "ref.bin")
    assert view.right.is_read_only()
    assert view.diff_offsets() == [1]
    view.left.select_range(1, 1)
    view.left.fill(b"\x01")
    assert view.diff_offsets() == []
    assert "no differences" in view.right_header.text()
    view.left.select_range(3, 3)
    view.left.fill(b"\x09")
    assert view.diff_offsets() == [3]
    assert view.left.diff_offsets() == [3]
    assert "1 difference" in view.right_header.text()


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
    pytest.importorskip("firestarter.protocols")  # a CLI without the protocol table skips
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
    assert seen == [2, 16, 17, 18, 19, 2]  # past the end of the buffer, then wraps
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


def test_force_is_a_check_box_that_goes_to_the_call(app, fake_session):
    from PySide6.QtWidgets import QCheckBox

    win = _window_with_chip(app)
    assert isinstance(win.force, QCheckBox) and not win.force.isChecked()
    fake_session.results["chip_id"] = _chip_id_ok()
    win.do_id()
    _wait_idle(app, win)
    win.force.setChecked(True)
    win.do_id()
    _wait_idle(app, win)
    assert [c[3]["force"] for c in fake_session.calls] == [False, True]
    win.close()


def _chip_id_ok():
    from firestarter.api import ChipIdResult

    return ChipIdResult(match=True, expected=0xDA08, detected=0xDA08)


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
            hw_revision="Rev 2.1",
            hw_detected="Rev 2.0-class",
            hw_override=True,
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
    tips = [win.port.itemData(i, Qt.ToolTipRole) or "" for i in range(win.port.count())]
    assert not any("/dev/" in t for t in items + tips)  # the list never shows a port
    assert items == [
        "Arduino Uno 1",
        "Arduino Uno 2",
        "USB serial board (CH340) — no Firestarter firmware",
        "Other port…",
    ]
    assert win.refresh_btn.isEnabled()
    assert win.prog_card.isAncestorOf(win.port)  # the list is in the programmer panel
    assert win.prog_card.isAncestorOf(win.refresh_btn)
    assert win.current_programmer().port == "/dev/ttyACM0"
    assert win.prog_card.title.text() == "Arduino Uno 1"
    assert win.prog_card.sub.text() == "/dev/ttyACM0"  # only the port under the name
    facts = win.prog_card.facts()
    assert facts["Firmware"] == "3.3.2"
    assert facts["Hardware"] == "Rev 2.1 (Rev 2.0-class)"  # in use (detected)
    assert "Detected" not in facts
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
    assert [win.port.itemText(i) for i in range(win.port.count())] == ["Other port…"]
    assert win.current_programmer() is None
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


def test_only_the_operations_of_the_chip_are_enabled(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win._load_chips()

    def state(key):
        b = win.btns[key]
        return b.isEnabled(), b.toolTip()

    win.set_chip(_chip(win, "W27C512"))  # electrically erasable, with a chip ID
    assert state("erase") == (True, "") and state("blank") == (True, "")
    assert state("id") == (True, "") and win.btns["read"].isEnabled()

    win.set_chip(_chip(win, "27C256"))  # UV-EPROM
    assert state("erase") == (False, "A UV-EPROM is erased with UV light.")
    assert state("blank") == (True, "") and state("id") == (True, "")

    win.set_chip(_chip(win, "AT28C16"))  # /OE Chip Erase, no chip ID in the database
    assert state("erase") == (True, "") and state("blank") == (True, "")
    assert state("id") == (False, "The database has no chip ID for this chip.")

    for chip in ("AT28C256", "AM28C16A"):  # 28C EEPROMs without the /OE Chip Erase
        win.set_chip(_chip(win, chip))
        assert not win.btns["erase"].isEnabled()
        assert "no chip erase that the programmer can use" in state("erase")[1]
        assert state("blank") == (True, "")

    win.set_chip(_chip(win, "61256"))  # SRAM
    assert state("erase") == (False, "An SRAM or FRAM has no erase.")
    assert state("blank") == (False, "An SRAM or FRAM has no blank state.")
    assert win.btns["read"].isEnabled() and win.btns["ram_test"].isEnabled()

    win.set_chip(None)
    assert state("erase") == (False, "") and state("blank") == (False, "")
    win.close()


# ---- chip operations through firestarter.api (a FakeSession, see conftest) ----


def _window_with_chip(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win._load_chips()
    win.set_chip(next(c for c in win.chips if c.part == "W27C512"))
    return win


def _wait_idle(app, win):
    from PySide6.QtCore import QDeadlineTimer, QEventLoop

    deadline = QDeadlineTimer(5000)
    while win.worker is not None and not deadline.hasExpired():
        app.processEvents(QEventLoop.AllEvents, 20)
    app.processEvents()
    assert win.worker is None


def _log(win, level=None):
    return [t for _, lv, t in win.log._lines if level is None or lv == level]


def _outcome(bad_ranges, total=16):
    from firestarter.api import CompareOutcome, CompareResult, MismatchRange

    ranges = [MismatchRange(a, b, b - a + 1) for a, b in bad_ranges]
    bad = sum(r.count for r in ranges)
    result = CompareResult(
        total=total,
        compared=total,
        compared_start=0,
        compared_end=total - 1,
        bad=bad,
        ranges=ranges,
        extra_ranges=0,
        extra_bytes=0,
        aborted=False,
    )
    return CompareOutcome(match=bad == 0, result=result)


def _dialog(win, level, headline_start):
    d = win.result_dialog
    assert d is not None and d.isVisible()
    assert d.outcome.level == level
    assert d.headline.text().startswith(headline_start), d.headline.text()
    return d


def test_read_puts_the_bytes_into_the_buffer(app, fake_session):
    win = _window_with_chip(app)
    win.force.setChecked(True)
    fake_session.results["read"] = bytes(range(32))
    win.do_read()
    assert win.busy() and win.cancel_btn.isVisibleTo(win)
    _wait_idle(app, win)
    method, port, args, kwargs = fake_session.calls[0]
    assert (method, args, kwargs["force"]) == ("read", (win.current_chip().cli_name,), True)
    assert win.hex.data() == bytes(range(32))
    assert "W27C512 (read)" in win.file_label.text()
    assert win.progress.value() == 100
    d = _dialog(win, "ok", "Read complete")
    assert d.subtitle.text() == f"W27C512 · {win.current_chip().manufacturer}"
    assert "/dev/" not in d.subtitle.text() and "programmer" not in d.subtitle.text()
    assert d.facts()["Size"] == "32 bytes"
    assert any(t.startswith("Read: Read complete — Size: 32 bytes") for t in _log(win, "ok"))
    assert win.btns["read"].isEnabled()
    win.close()


def test_verify_mismatch_shows_the_ranges_and_goes_to_the_first(app, fake_session):
    win = _window_with_chip(app)
    win._set_buffer(bytes(16), "buffer")
    fake_session.results["verify"] = _outcome([(4, 5), (9, 9)])
    win.do_verify()
    _wait_idle(app, win)
    assert fake_session.calls[0][2] == (win.current_chip().cli_name, bytes(16))
    assert fake_session.calls[0][3]["full"] is True
    d = _dialog(win, "error", "Verify failed")
    assert d.facts()["Bad bytes"] == "3"
    assert d.facts()["First difference"] == "0x000004"
    assert d.details.isVisible()
    assert "Mismatch 0x000004-0x000005 (2 bytes)" in d.details.toPlainText()
    assert "Mismatch 0x000004-0x000005 (2 bytes)" in _log(win, "error")
    d.buttons["goto"].click()
    assert win.hex.cursor() == (4, 5)
    assert not d.isVisible()
    win.close()


def test_blank_check_ok(app, fake_session):
    win = _window_with_chip(app)
    fake_session.results["blank_check"] = _outcome([])
    win.do_blank()
    _wait_idle(app, win)
    d = _dialog(win, "ok", "The chip is blank")
    assert d.details is None and "goto" not in d.buttons
    win.close()


def test_erase_passes_the_options_to_the_call(app, fake_session, monkeypatch):
    from firestarter.api import EraseResult

    from firestarter_ui import erase_options
    from firestarter_ui.erase_options import EraseOptions

    answers = iter(
        [EraseOptions(None, False), EraseOptions(0x10000, False), EraseOptions(None, True)]
    )
    monkeypatch.setattr(erase_options, "ask_erase_options", lambda *a: next(answers))
    win = _window_with_chip(app)
    for result, headline in [
        (EraseResult(), "Erase complete"),
        (EraseResult(), "Sector erase complete"),
        (EraseResult(blank=_outcome([])), "Erase complete: the chip is blank"),
    ]:
        fake_session.results["erase"] = result
        win.do_erase()
        _wait_idle(app, win)
        _dialog(win, "ok", headline)
    assert [(c[3]["sector"], c[3]["blank_check"]) for c in fake_session.calls] == [
        (None, False),
        (0x10000, False),
        (None, True),
    ]
    win.close()


def test_erase_cancelled_sends_nothing(app, fake_session, monkeypatch):
    from firestarter_ui import erase_options

    monkeypatch.setattr(erase_options, "ask_erase_options", lambda *a: None)
    win = _window_with_chip(app)
    win.do_erase()
    assert win.worker is None and fake_session.calls == []
    win.close()


def test_write_shows_the_notice_and_the_verify(app, fake_session, monkeypatch):
    from firestarter.api import WriteResult

    from firestarter_ui import dialogs

    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: True)
    win = _window_with_chip(app)
    win._set_buffer(b"\x01\x02", "buffer")
    fake_session.results["write"] = WriteResult(verify=_outcome([], total=2), timing="0.1s")
    win.do_write()
    _wait_idle(app, win)
    assert fake_session.calls[0][3]["verify"] is True
    assert "write notice" in _log(win, "warn")
    d = _dialog(win, "warn", "Write complete and verified")  # the notice is a warning
    assert d.facts()["Verify"] == "OK"
    assert "write notice" in d.details_text() and d.details is None  # short: shown as text
    win.close()


def test_write_options_go_to_the_call_and_reset_on_a_chip_change(app, fake_session, monkeypatch):
    from firestarter.api import WriteResult

    from firestarter_ui import dialogs
    from firestarter_ui.write_options import DEFAULT, WriteOptions

    asked = []
    monkeypatch.setattr(
        dialogs, "confirm", lambda parent, title, text, **k: asked.append(text) or True
    )
    win = _window_with_chip(app)
    win.show()
    win._set_buffer(b"\x01\x02", "buffer")
    assert win.write_opts_btn.isEnabled()
    assert win.write_opts_label.isHidden()
    win._set_write_options(
        WriteOptions(verify=False, skip_erase=True, skip_sdp_unlock=True, pulse_us=200)
    )
    assert not win.write_opts_label.isHidden()
    assert "no verify" in win.write_opts_label.text()
    fake_session.results["write"] = WriteResult(verify=None, timing="0.1s")
    win.do_write()
    _wait_idle(app, win)
    kw = fake_session.calls[0][3]
    assert (kw["verify"], kw["full"], kw["skip_erase"], kw["pulse_us"]) == (False, False, True, 200)
    assert kw["skip_sdp_unlock"] is False  # W27C512 has no SDP
    assert "skip erase" in asked[0] and "skip SDP unlock" not in asked[0]

    win.set_chip(win.current_chip())  # the same chip keeps its options
    assert win._write_options != DEFAULT
    win.set_chip(next(c for c in win.chips if c.part == "27128"))
    assert win._write_options == DEFAULT
    assert win.write_opts_label.isHidden()
    assert any("Write options reset" in t for t in _log(win))
    win.close()


def test_write_options_dialog_shows_only_the_options_of_the_chip(app):
    from firestarter_ui.chips import load_chips
    from firestarter_ui.write_options import DEFAULT, WriteOptions
    from firestarter_ui.write_options_dialog import WriteOptionsDialog

    chips = {c.cli_name: c for c in load_chips()}
    eeprom = WriteOptionsDialog(chips["AT28C256"], DEFAULT, can_erase=False)
    assert not eeprom.skip_sdp_unlock.isHidden()
    assert eeprom.skip_erase.isHidden() and eeprom.pulse_row.isHidden()
    assert eeprom.vpe_as_vpp.isHidden() and not eeprom.verify.isHidden()

    eprom = WriteOptionsDialog(chips["W27C512"], WriteOptions(skip_sdp_unlock=True), can_erase=True)
    assert eprom.skip_sdp_unlock.isHidden() and not eprom.vpe_as_vpp.isHidden()
    assert eprom.verify.isChecked() and not eprom.pulse_us.isEnabled()
    eprom.pulse.setChecked(True)
    eprom.pulse_us.setValue(300)
    eprom.verify.setChecked(False)
    assert eprom.options() == WriteOptions(verify=False, pulse_us=300)
    eprom.reset()
    assert eprom.options() == DEFAULT


def test_errors_are_shown_by_type(app, fake_session):
    from firestarter.api import OperationFailedError, RefusedError, SerialError

    win = _window_with_chip(app)
    fake_session.raises["blank_check"] = RefusedError("the start address is negative.")
    win.do_blank()
    _wait_idle(app, win)
    d = _dialog(win, "warn", "Blank check refused")
    assert d.facts()["Reason"] == "the start address is negative."
    fake_session.raises["blank_check"] = OperationFailedError(
        "Blank check of W27C512 failed", cause=SerialError("no programmer found")
    )
    win.do_blank()
    _wait_idle(app, win)
    from shiboken6 import isValid

    assert win.result_dialog is not d and not isValid(d)  # the new result replaces the old
    d = _dialog(win, "error", "Blank check failed")
    assert "Cause: SerialError: no programmer found" in d.details_text()
    assert win.btns["blank"].isEnabled()
    win.close()


def test_cancel_stops_the_operation(app, fake_session):
    import threading

    win = _window_with_chip(app)
    fake_session.gate = threading.Event()
    win.do_read()
    win.cancel_btn.click()
    assert not win.cancel_btn.isEnabled()
    fake_session.gate.set()
    _wait_idle(app, win)
    _dialog(win, "warn", "Read cancelled")
    assert win.hex.data() == b""
    assert win.btns["read"].isEnabled() and not win.cancel_btn.isVisibleTo(win)
    win.close()


def test_chip_id_ok(app, fake_session):
    win = _window_with_chip(app)
    fake_session.results["chip_id"] = _chip_id_ok()
    win.do_id()
    _wait_idle(app, win)
    assert _dialog(win, "ok", "Chip ID OK").facts()["Chip ID"] == "0xDA08"
    win.close()


def test_chip_id_mismatch_offers_the_candidates(app, fake_session):
    from firestarter.api import ChipIdResult

    win = _window_with_chip(app)
    other = next(c for c in win.chips if c.part == "27C256")
    fake_session.results["chip_id"] = ChipIdResult(
        match=False,
        expected=0xDA08,
        detected=0x8C,
        candidates=[{"name": other.aliases, "manufacturer": other.manufacturer}],
    )
    win.do_id()
    _wait_idle(app, win)
    d = _dialog(win, "error", "Chip ID mismatch")
    assert (d.facts()["Expected"], d.facts()["Read"]) == ("0xDA08", "0x008C")
    assert [d.chip_list.item(i).text() for i in range(d.chip_list.count())] == [
        f"27C256 — {other.manufacturer}"
    ]
    d.buttons["select"].click()
    assert win.current_chip() == other
    assert not d.isVisible()
    win.close()


def test_close_waits_for_a_running_operation(app, fake_session):
    import threading

    win = _window_with_chip(app)
    win.show()
    fake_session.gate = threading.Event()
    win.do_read()
    assert win.close() is False  # cancelled, not closed: the thread still runs
    assert win.isVisible() and win.worker.is_cancelling()
    fake_session.gate.set()
    _wait_idle(app, win)
    assert not win.isVisible()  # closed when the thread finished


def test_other_port_is_added_and_probed(app, fake_session, monkeypatch):
    from firestarter.api import ProgrammerInfo

    from firestarter_ui import dialogs
    from firestarter_ui.app import OTHER_PORT, MainWindow

    fake_session.results["identify"] = ProgrammerInfo.from_identity(
        "/dev/ttyS5", "3.3.2:uno", "Rev 2.2"
    )
    monkeypatch.setattr(dialogs, "get_text", lambda *a, **k: (" /dev/ttyS5 ", True))
    win = MainWindow()
    win.settings.remove("port")
    win._refresh_ports()
    win.port.setCurrentIndex(win.port.findData(OTHER_PORT))
    win._programmer_picked()
    _finish_probe(app, win)
    assert [c[:2] for c in fake_session.calls] == [("identify", "/dev/ttyS5")]
    assert [win.port.itemText(i) for i in range(win.port.count())] == [
        "Arduino Uno",
        "Other port…",
    ]
    assert win.current_programmer().port == "/dev/ttyS5"
    assert win.prog_card.facts()["Hardware"] == "Rev 2.2"
    win.settings.remove("port")
    win.close()


def test_an_other_port_without_firmware_is_not_named_by_its_port(app, monkeypatch, fake_session):
    from firestarter_ui import dialogs
    from firestarter_ui.app import OTHER_PORT, MainWindow

    fake_session.raises["identify"] = OSError("no answer")  # the typed port has no firmware
    monkeypatch.setattr(dialogs, "get_text", lambda *a, **k: ("/dev/ttyS5", True))
    win = MainWindow()
    win.settings.remove("port")
    win._refresh_ports()
    win.port.setCurrentIndex(win.port.findData(OTHER_PORT))
    win._programmer_picked()
    _finish_probe(app, win)
    assert [win.port.itemText(i) for i in range(win.port.count())] == [
        "Serial port — no Firestarter firmware",
        "Other port…",
    ]
    assert win.current_programmer().port == "/dev/ttyS5"
    win.settings.remove("port")
    win.close()


def test_other_port_cancelled_goes_back(app, monkeypatch):
    from firestarter_ui import dialogs
    from firestarter_ui.app import OTHER_PORT, MainWindow

    _bench(monkeypatch)
    monkeypatch.setattr(dialogs, "get_text", lambda *a, **k: ("", False))
    win = MainWindow()
    win.settings.remove("port")
    win._refresh_ports()
    _finish_probe(app, win)
    win.port.setCurrentIndex(1)
    win._programmer_picked()
    win.port.setCurrentIndex(win.port.findData(OTHER_PORT))
    win._programmer_picked()
    assert win.current_programmer().port == "/dev/ttyACM1"
    win.settings.remove("port")
    win.close()


# ---- modal dialogs: a title and a close button, no minimize or maximize button ----


def _no_min_max(widget):
    flags = widget.windowFlags()
    assert flags & Qt.WindowCloseButtonHint
    assert not flags & Qt.WindowMinimizeButtonHint
    assert not flags & Qt.WindowMaximizeButtonHint


def test_the_app_dialogs_have_no_minimize_or_maximize_button(app, fake_session):
    from firestarter_ui import pin_layout

    win = _window_with_chip(app)
    _no_min_max(win.picker)
    dlg = pin_layout.show_pin_layout(win.current_chip(), win)
    _no_min_max(dlg)
    dlg.close()
    fake_session.results["chip_id"] = _chip_id_ok()
    win.do_id()
    _wait_idle(app, win)
    _no_min_max(win.result_dialog)
    win.close()


def test_the_question_boxes_have_no_minimize_or_maximize_button(app, monkeypatch):
    from PySide6.QtWidgets import QDialog, QInputDialog, QMessageBox

    from firestarter_ui import dialogs

    seen = []

    def fake_exec(answer):
        def run(self):
            seen.append(self)
            _no_min_max(self)
            return answer

        return run

    monkeypatch.setattr(QInputDialog, "exec", fake_exec(QDialog.Accepted))
    assert dialogs.get_text(None, "Go to", "Address:", "0x10") == ("0x10", True)
    monkeypatch.setattr(QMessageBox, "exec", fake_exec(QMessageBox.Yes))
    assert dialogs.confirm(None, "Write chip", "Write?") is True
    dialogs.warn(None, "Pin layout", "No pin layout.")
    monkeypatch.setattr(QMessageBox, "exec", fake_exec(QMessageBox.Cancel))
    assert dialogs.confirm(None, "Erase chip", "Erase?", danger=True) is False
    assert seen[-1].defaultButton() == seen[-1].button(QMessageBox.Cancel)
    for answer, word in [
        (QMessageBox.Save, "save"),
        (QMessageBox.Discard, "discard"),
        (QMessageBox.Cancel, "cancel"),
    ]:
        monkeypatch.setattr(QMessageBox, "exec", fake_exec(answer))
        assert dialogs.ask_save(None, "Unsaved changes", "Save?") == word
    assert seen[-1].defaultButton() == seen[-1].button(QMessageBox.Save)
    assert len(seen) == 7


def _bench_rev(monkeypatch, revision):
    """One programmer that reports ``revision``."""
    from dataclasses import replace

    from firestarter_ui import programmers
    from firestarter_ui.programmers import Programmer

    found = [Programmer("/dev/ttyACM0", "Arduino Uno")]
    monkeypatch.setattr(programmers, "discover", lambda: found)
    monkeypatch.setattr(
        programmers,
        "probe",
        lambda p: replace(p, status=programmers.READY, fw_version="3.3.2", hw_revision=revision),
    )


def _chip(win, part):
    return next(c for c in win.chips if c.part == part)


def test_the_programmer_panel_shows_the_jumpers_of_the_chip(app, monkeypatch):
    from firestarter_ui.app import MainWindow

    _bench_rev(monkeypatch, "Rev 2.3")
    win = MainWindow()
    win.settings.remove("chip")
    win._load_chips()
    win.set_chip(None)
    win._refresh_ports()
    _finish_probe(app, win)
    view = win.jumpers
    assert view.isVisibleTo(win)
    (jp4,) = view.settings.headers
    assert jp4.bridge is None and view.instructions() == [""]  # no chip: empty pins
    win.set_chip(_chip(win, "27C256"))
    assert view.settings.chip == win.current_chip().cli_name
    assert view.instructions() == ["Fit the jumper toward the board edge."]
    assert view.drawings[0].header.bridge == view.drawings[0].header.pins[1].name
    win.set_chip(None)
    assert view.settings.chip is None
    win.close()


@pytest.mark.parametrize(
    ("revision", "names"),
    [
        ("Rev 1", ["JP2", "JP1", "JP3"]),
        ("Rev 2.0-class", ["JP4"]),
        ("Rev 2.2", ["JP4"]),
    ],
)
def test_the_revision_picks_the_headers(app, monkeypatch, revision, names):
    from firestarter.api import HeaderShape

    from firestarter_ui.app import MainWindow

    _bench_rev(monkeypatch, revision)
    win = MainWindow()
    win.settings.remove("chip")
    win._refresh_ports()
    _finish_probe(app, win)
    assert [h.name for h in win.jumpers.settings.headers] == names
    shape = win.jumpers.settings.headers[0].shape
    expected = {"Rev 1": HeaderShape.COLUMN, "Rev 2.0-class": HeaderShape.PAIR}
    assert shape is expected.get(revision, HeaderShape.CORNER)
    win.close()


def test_no_jumpers_without_a_known_revision(app, monkeypatch):
    from firestarter_ui.app import MainWindow

    win = MainWindow()  # no programmer found
    assert win.jumpers.settings is None and not win.jumpers.isVisibleTo(win)
    win.close()
    _bench_rev(monkeypatch, "rev_unknown")
    win = MainWindow()
    win._refresh_ports()
    _finish_probe(app, win)
    assert win.jumpers.settings is None and not win.jumpers.isVisibleTo(win)
    win.close()


def _fresh_window(app):
    from firestarter_ui.app import MainWindow

    s = MainWindow().settings
    for key in ("log/collapsed", "log/sizes", "log/filter"):
        s.remove(key)
    win = MainWindow()
    win.show()
    app.processEvents()
    return win


def test_the_log_collapses_to_its_bar_and_comes_back(app):
    win = _fresh_window(app)
    log = win.log
    before = win.vsplit.sizes()
    assert not log.is_collapsed() and win.log_act.isChecked()
    log.toggle.click()
    assert log.is_collapsed() and log.view.isHidden() and not log.bar.isHidden()
    assert not win.log_act.isChecked()
    assert win.vsplit.sizes()[1] <= log.bar_height() + 1
    win.log_act.trigger()  # View → Show log
    assert not log.is_collapsed() and win.log_act.isChecked()
    assert win.vsplit.sizes() == before
    win.close()


def test_the_log_state_comes_back_after_a_restart(app):
    from firestarter_ui.app import MainWindow
    from firestarter_ui.log_panel import WARNING

    win = _fresh_window(app)
    win.vsplit.setSizes([400, 300])
    win._save_log_sizes()
    win.log.filter.setCurrentIndex(WARNING)
    win.log.set_collapsed(True)
    win.close()
    again = MainWindow()
    assert again.log.is_collapsed()
    assert again.log.filter.currentIndex() == WARNING
    again.log.set_collapsed(False)
    assert again.settings.value("log/collapsed") in (False, "false")
    again.close()


def test_the_levels_have_log_level_names(app):
    from firestarter_ui.log_panel import INFO

    win = _fresh_window(app)
    names = [win.log.filter.itemText(i) for i in range(win.log.filter.count())]
    assert names == ["Debug", "Info", "Warning", "Error"]
    assert win.log.filter.currentIndex() == INFO
    win.close()


def test_the_collapsed_bar_shows_the_last_problem(app):
    from firestarter_ui.log_panel import LOG_COLORS

    win = _fresh_window(app)
    log = win.log
    log.clear()
    log.set_collapsed(True)
    log.add("Chip ID: 0x1234")
    assert log.last.full_text() == "" and log.last.isHidden()
    log.add("VPP is 0.4 V above the target", "warn", "10:00:01")
    log.add("Read done")  # an info line does not replace the warning
    assert log.last.full_text() == "VPP is 0.4 V above the target"  # no time on the bar
    assert LOG_COLORS["warn"] in log.last.styleSheet()
    assert not log.last.isHidden()
    log.add("Verify: 3 bytes differ", "error", "10:00:02")
    assert log.last.full_text() == "Verify: 3 bytes differ"
    assert LOG_COLORS["error"] in log.last.styleSheet()
    log.add("SerialComm WARNING: retry", "debug")  # the package log does not count
    assert "Verify" in log.last.full_text()

    log.last.clicked.emit()  # a click on the message opens the log
    assert not log.is_collapsed() and log.last.isHidden()
    log.set_collapsed(True)
    assert not log.last.isHidden()
    log.clear()
    assert log.last.full_text() == "" and log.last.isHidden()
    log.set_collapsed(False)
    win.close()


def test_the_log_shows_milliseconds(app):
    import re
    import time
    from types import SimpleNamespace

    win = _fresh_window(app)
    log = win.log
    log.clear()
    log.add("Read done")
    assert re.match(r"^\d\d:\d\d:\d\d\.\d{3}  Read done$", log.view.toPlainText())
    t = time.mktime((2026, 12, 22, 14, 3, 27, 0, 0, -1)) + 0.042
    log.add_line(SimpleNamespace(level="debug", source="SerialComm", text="sent", time=t))
    assert _log(win, "debug") == ["SerialComm: sent"]
    assert log._lines[-1][0] == "14:03:27.042"
    log.clear()
    win.close()


def test_a_long_problem_is_cut_to_the_bar(app):
    win = _fresh_window(app)
    log = win.log
    width = win.width()
    log.set_collapsed(True)
    log.add("x" * 2000, "error")
    app.processEvents()
    assert win.width() == width
    assert log.last.text().endswith("…") and len(log.last.text()) < 2000
    assert "x" * 2000 in log.last.toolTip()
    log.set_collapsed(False)
    win.close()


def test_the_splitter_keeps_the_log(app):
    win = _fresh_window(app)
    assert not win.vsplit.childrenCollapsible()
    win.close()


def test_debug_shows_the_package_log_and_runs_verbose(app, fake_session):
    import logging

    from firestarter_ui.log_panel import DEBUG, INFO

    win = _window_with_chip(app)
    win.log.filter.setCurrentIndex(INFO)
    root_level = logging.getLogger().level
    logging.getLogger("SerialComm").debug("not captured")
    win.log.filter.setCurrentIndex(DEBUG)
    assert win.log.debug and win._detach_log is not None
    logging.getLogger("SerialComm").debug("sent 58 bytes")
    logging.getLogger("RURP").warning("VPP low")
    app.processEvents()
    debug = _log(win, "debug")
    assert "SerialComm: sent 58 bytes" in debug and "RURP WARNING: VPP low" in debug
    assert not any("not captured" in t for t in _log(win))
    assert "sent 58 bytes" in win.log.view.toPlainText()

    fake_session.results["read"] = b"\x00" * 16
    win.do_read()
    _wait_idle(app, win)
    assert fake_session.made[-1].verbose is True

    win.log.filter.setCurrentIndex(INFO)  # leaving Debug detaches and hides the debug lines
    assert win._detach_log is None and not win.log.debug
    assert logging.getLogger().level == root_level
    assert "sent 58 bytes" not in win.log.view.toPlainText()
    logging.getLogger("SerialComm").debug("after")
    app.processEvents()
    assert not any("after" in t for t in _log(win, "debug"))
    win.do_read()
    _wait_idle(app, win)
    assert fake_session.made[-1].verbose is False
    win.close()


def test_closing_the_window_detaches_the_debug_log(app):
    import logging

    from firestarter_ui.log_panel import DEBUG

    win = _fresh_window(app)
    handlers = len(logging.getLogger().handlers)
    win.log.filter.setCurrentIndex(DEBUG)
    assert len(logging.getLogger().handlers) == handlers + 1
    win.close()
    assert win._detach_log is None
    assert len(logging.getLogger().handlers) == handlers
    win.settings.remove("log/filter")  # the next window starts without Debug


def test_empty_range_fields_pass_no_address_or_size(app, fake_session):
    win = _window_with_chip(app)
    fake_session.results["blank_check"] = _outcome([])
    win.do_blank()
    _wait_idle(app, win)
    kwargs = fake_session.calls[0][3]
    assert kwargs["address"] is None and kwargs["size"] is None and kwargs["full"] is True
    assert "Range" not in _dialog(win, "ok", "The chip is blank").facts()
    win.close()


def test_read_passes_the_start_and_size_and_shows_the_range(app, fake_session):
    win = _window_with_chip(app)
    win.range_start.setText("0x1000")
    win.range_size.setText("32")
    fake_session.results["read"] = bytes(32)
    win.do_read()
    _wait_idle(app, win)
    kwargs = fake_session.calls[0][3]
    assert (kwargs["address"], kwargs["size"]) == (0x1000, 32)
    d = _dialog(win, "ok", "Read complete")
    assert d.facts()["Range"] == "0x001000–0x00101F"
    win.close()


def test_write_passes_the_start_and_ignores_the_size(app, fake_session, monkeypatch):
    from firestarter_ui import dialogs

    asked = []
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: asked.append(k) or True)
    win = _window_with_chip(app)
    win._set_buffer(b"\x01\x02\x03", "buffer")
    win.range_start.setText("0x10")
    win.range_size.setText("0x99")
    fake_session.results["write"] = _write_ok()
    win.do_write()
    _wait_idle(app, win)
    kwargs = fake_session.calls[0][3]
    assert kwargs["address"] == 0x10 and "size" not in kwargs
    assert asked[0]["danger"] is True
    assert (
        _dialog(win, "warn", "Write complete and verified").facts()["Range"] == "0x000010–0x000012"
    )
    win.close()


def test_write_from_zero_asks_without_the_erase_warning(app, fake_session, monkeypatch):
    from firestarter_ui import dialogs

    asked = []
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: asked.append(k) or True)
    win = _window_with_chip(app)
    win._set_buffer(b"\x01", "buffer")
    fake_session.results["write"] = _write_ok()
    win.do_write()
    _wait_idle(app, win)
    assert asked[0]["danger"] is False
    assert fake_session.calls[0][3]["address"] is None
    win.close()


def test_verify_goes_to_the_first_difference_in_the_buffer(app, fake_session):
    win = _window_with_chip(app)
    win._set_buffer(bytes(16), "buffer")
    win.range_start.setText("0x10")
    fake_session.results["verify"] = _outcome([(0x14, 0x15)])
    win.do_verify()
    _wait_idle(app, win)
    assert fake_session.calls[0][3]["address"] == 0x10
    d = _dialog(win, "error", "Verify failed")
    assert d.facts()["First difference"] == "0x000014"
    d.buttons["goto"].click()
    assert win.hex.cursor() == (4, 5)
    win.close()


def test_a_range_that_is_not_a_number_runs_nothing(app, fake_session):
    win = _window_with_chip(app)
    win.range_size.setText("ten")
    win.do_read()
    assert fake_session.calls == []
    assert win.statusBar().currentMessage() == "Not a valid address"
    win.close()


def test_a_start_past_the_chip_end_runs_nothing(app, fake_session):
    win = _window_with_chip(app)  # W27C512: 0x10000 bytes
    win.range_start.setText("0x10000")
    win.do_read()
    assert fake_session.calls == []
    assert win.worker is None
    assert win.statusBar().currentMessage() == "Start 0x10000 is past the end of W27C512 (0xFFFF)"
    win.close()


def test_a_start_and_size_past_the_chip_end_runs_nothing(app, fake_session):
    win = _window_with_chip(app)
    win.range_start.setText("0xF000")
    win.range_size.setText("0x1001")
    win.do_read()
    win.do_blank()
    assert fake_session.calls == []
    assert win.statusBar().currentMessage() == (
        "Start + Size runs past the end of W27C512: 0xF000 + 0x1001 > 0x10000"
    )
    win.close()


def test_a_range_to_the_last_byte_runs(app, fake_session):
    win = _window_with_chip(app)
    win.range_start.setText("0xF000")
    win.range_size.setText("0x1000")
    fake_session.results["read"] = bytes(0x1000)
    win.do_read()
    _wait_idle(app, win)
    assert fake_session.calls[0][3]["size"] == 0x1000
    win.close()


def test_a_write_or_verify_past_the_chip_end_runs_nothing(app, fake_session, monkeypatch):
    from firestarter_ui import dialogs

    asked = []
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: asked.append(k) or True)
    win = _window_with_chip(app)
    win._set_buffer(bytes(0x20), "buffer")
    win.range_start.setText("0xFFF0")
    win.do_write()
    win.do_verify()
    assert fake_session.calls == []
    assert asked == []  # refused before the write confirm
    assert win.statusBar().currentMessage() == (
        "The buffer runs past the end of W27C512: 0xFFF0 + 0x20 > 0x10000"
    )
    win.close()


def test_a_ranged_read_names_the_range_in_the_buffer_label(app, fake_session):
    win = _window_with_chip(app)
    win.range_start.setText("0x1000")
    win.range_size.setText("0x1000")
    fake_session.results["read"] = bytes(0x1000)
    win.do_read()
    _wait_idle(app, win)
    assert win.file_label.text().startswith("W27C512 (read @ 0x1000–0x1FFF) · 4,096 bytes · ")
    win.close()


def test_verify_with_a_size_says_the_size_is_ignored(app, fake_session):
    import threading

    win = _window_with_chip(app)
    win._set_buffer(bytes(16), "buffer")
    win.range_size.setText("0x99")
    fake_session.results["verify"] = _outcome([])
    fake_session.gate = threading.Event()
    win.do_verify()
    message = win.statusBar().currentMessage()
    fake_session.gate.set()
    _wait_idle(app, win)
    assert message == "Working… Verify ignores Size: the buffer sets the size"
    assert "size" not in fake_session.calls[0][3]
    win.close()


def test_the_pin_layout_action_needs_a_chip(app):
    win = _window_with_chip(app)
    assert win.info_act.isEnabled()
    win.set_chip(None)
    assert not win.info_act.isEnabled()
    win.close()


def _write_ok():
    from firestarter.api import WriteResult

    return WriteResult(verify=_outcome([], total=3), timing="0.1s")


# ---- editing the buffer in the main window ----


def test_an_edit_marks_the_window_and_save_clears_it(app, tmp_path, monkeypatch):
    import zlib

    from PySide6.QtWidgets import QFileDialog

    from firestarter_ui.app import MainWindow

    src = tmp_path / "rom.bin"
    src.write_bytes(bytes(16))
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *a, **k: (str(src), ""))
    win = MainWindow()
    win.open_file()
    assert not win.isWindowModified()
    assert f"CRC32 0x{zlib.crc32(bytes(16)):08X}" in win.file_label.text()
    win.hex.select_range(0, 1)
    win.hex.fill(b"\x55")
    assert win.isWindowModified()
    assert f"CRC32 0x{zlib.crc32(b'UU' + bytes(14)):08X}" in win.file_label.text()
    assert "Checksum 0x00AA" in win.file_label.text()

    def no_dialog(*a, **k):
        raise AssertionError("Save asked for a file")

    monkeypatch.setattr(QFileDialog, "getSaveFileName", no_dialog)
    assert win.save_act.isEnabled() and win.save_file()  # the opened file: no question
    assert src.read_bytes() == b"UU" + bytes(14)
    assert not win.isWindowModified()
    win.hex.undo_stack.undo()
    assert win.isWindowModified()  # the file now differs from the buffer
    assert "Checksum 0x0000" in win.file_label.text()

    other = tmp_path / "copy.bin"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(other), ""))
    assert win.save_file_as()
    assert other.read_bytes() == bytes(16)
    assert not win.isWindowModified()
    assert "copy.bin" in win.file_label.text()
    win.setWindowModified(False)
    win.close()


def test_save_without_a_file_asks_and_a_cancel_writes_nothing(app, monkeypatch):
    from PySide6.QtWidgets import QFileDialog

    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win._set_buffer(bytes(4), "W27C512 (read)")
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: ("", ""))
    assert win.save_file() is False
    win.close()


def test_a_read_gives_a_clean_buffer(app, fake_session):
    win = _window_with_chip(app)
    win.force.setChecked(True)
    win._set_buffer(bytes(4), "old")
    win.hex.fill(b"\x01")
    assert win.isWindowModified()
    fake_session.results["read"] = bytes(range(32))
    win.do_read()
    assert win.hex.is_read_only()  # no edits while the operation runs
    assert not win.paste_act.isEnabled() and not win.fill_act.isEnabled()
    assert not win.undo_act.isEnabled() and not win.redo_act.isEnabled()
    before = win.hex.data()
    win.undo_act.trigger()
    win.hex.undo()  # the view guards undo too, not only the action
    assert win.hex.data() == before  # undo does not change the buffer during the read
    _wait_idle(app, win)
    assert not win.hex.is_read_only()
    assert win.hex.data() == bytes(range(32))
    assert not win.isWindowModified()
    win.close()


def test_paste_and_fill_from_the_edit_menu(app, monkeypatch):
    from PySide6.QtGui import QGuiApplication

    from firestarter_ui import dialogs
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win._set_buffer(bytes(8), "buf")
    win.hex.select_range(0, 3)
    monkeypatch.setattr(dialogs, "get_text", lambda *a, **k: ("ff", True))
    win.fill_act.trigger()
    assert win.hex.data() == b"\xff" * 4 + bytes(4)
    monkeypatch.setattr(dialogs, "get_text", lambda *a, **k: ("zz", True))
    win.fill_selection()
    assert win.statusBar().currentMessage() == "Not valid hex"
    QGuiApplication.clipboard().setText("12 34")
    win.hex.select_range(4, 4)
    win.paste_act.trigger()
    assert win.hex.data()[4:6] == b"\x12\x34"
    QGuiApplication.clipboard().setText("no hex")
    before = win.hex.data()
    win.paste_bytes()
    assert win.statusBar().currentMessage() == "Not valid hex"
    assert win.hex.data() == before
    win.undo_act.trigger()
    assert win.hex.data()[4:6] == bytes(2)
    win.redo_act.trigger()
    assert win.hex.data()[4:6] == b"\x12\x34"
    win.setWindowModified(False)
    win.close()


@pytest.mark.parametrize("answer", ["cancel", "discard", "save"])
def test_quit_asks_about_unsaved_changes(app, tmp_path, monkeypatch, answer):
    from PySide6.QtWidgets import QFileDialog

    from firestarter_ui import dialogs
    from firestarter_ui.app import MainWindow

    out = tmp_path / "out.bin"
    asked = []
    monkeypatch.setattr(dialogs, "ask_save", lambda *a: asked.append(a) or answer)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), ""))
    win = MainWindow()
    win.show()
    win._set_buffer(bytes(4), "buf")
    assert win.close() is True and not asked  # no edit: no question
    win.show()
    win.hex.fill(b"\x07")
    closed = win.close()
    assert len(asked) == 1
    assert closed is (answer != "cancel")
    assert win.isVisible() is (answer == "cancel")
    assert out.exists() is (answer == "save")
    if answer == "save":
        assert out.read_bytes() == b"\x07" + bytes(3)
    if answer == "cancel":
        win.setWindowModified(False)
        win.close()


def _ram_chip(win, non_volatile=False):
    return next(c for c in win.chips if c.is_ram and c.non_volatile == non_volatile)


def test_the_chip_list_marks_ram_parts(app):
    from firestarter_ui.chips import load_chips

    chips = load_chips()
    w27c512 = next(c for c in chips if c.part == "W27C512")
    assert not w27c512.is_ram and not w27c512.non_volatile
    assert any(c.is_ram and c.kind == "SRAM" and not c.non_volatile for c in chips)
    assert any(c.is_ram and c.non_volatile for c in chips)
    assert all(c.is_ram for c in chips if c.non_volatile)


def test_ram_test_is_enabled_only_for_a_ram_chip(app, fake_session):
    win = _window_with_chip(app)
    win._set_enabled()
    assert not win.btns["ram_test"].isEnabled()
    win.set_chip(_ram_chip(win))
    win._set_enabled()
    assert win.hex.data() == b"" and win.btns["ram_test"].isEnabled()
    win.close()


def test_ram_test_passes(app, fake_session):
    from firestarter.api import RamTestResult

    win = _window_with_chip(app)
    chip = _ram_chip(win)
    win.set_chip(chip)
    win.force.setChecked(True)
    fake_session.results["ram_test"] = RamTestResult(passed=True, size=2048, seconds=0.1)
    win.do_ram_test()
    assert not win.btns["ram_test"].isEnabled()
    _wait_idle(app, win)
    method, port, args, kwargs = fake_session.calls[0]
    assert (method, args, kwargs["force"]) == ("ram_test", (chip.cli_name,), True)
    assert win.progress.value() == 100
    assert "ram_test notice" in _log(win, "warn")
    d = _dialog(win, "warn", "RAM test passed")  # the notice is a warning
    assert d.facts()["Tested"] == "2,048 bytes (2 KiB)"
    assert win.btns["ram_test"].isEnabled()
    win.close()


def test_ram_test_failure_and_refusal(app, fake_session):
    from firestarter.api import RamTestResult, RefusedError
    from firestarter.ram_test import RamTestFailure

    win = _window_with_chip(app)
    win.set_chip(_ram_chip(win))
    failure = RamTestFailure(element=0, address=0x40, expected=0x00, actual=0x08)
    fake_session.results["ram_test"] = RamTestResult(False, 2048, 0.1, failure)
    win.do_ram_test()
    _wait_idle(app, win)
    d = _dialog(win, "error", "RAM test failed")
    assert d.facts()["Address"] == "0x000040" and d.facts()["Bad bits"] == "0x08"
    fake_session.raises["ram_test"] = RefusedError("the chip is not a RAM.")
    win.do_ram_test()
    _wait_idle(app, win)
    assert _dialog(win, "warn", "RAM test refused").facts()["Reason"] == "the chip is not a RAM."
    win.close()


def test_ram_test_on_a_non_volatile_part_asks_first(app, fake_session, monkeypatch):
    from firestarter_ui import dialogs

    win = _window_with_chip(app)
    win.set_chip(_ram_chip(win, non_volatile=True))
    asked = []
    answer = [False]

    def confirm(_parent, title, text, **kw):
        asked.append((title, text, kw))
        return answer[0]

    monkeypatch.setattr(dialogs, "confirm", confirm)
    win.do_ram_test()
    assert fake_session.calls == [] and win.worker is None
    assert "non-volatile" in asked[0][1] and asked[0][2] == {"danger": True}
    answer[0] = True
    win.do_ram_test()
    _wait_idle(app, win)
    assert [c[0] for c in fake_session.calls] == ["ram_test"]
    win.close()


def test_ram_test_on_a_volatile_part_does_not_ask(app, fake_session, monkeypatch):
    from firestarter_ui import dialogs

    def confirm(*a, **k):
        raise AssertionError("no question for a volatile SRAM")

    monkeypatch.setattr(dialogs, "confirm", confirm)
    win = _window_with_chip(app)
    win.set_chip(_ram_chip(win))
    win.do_ram_test()
    _wait_idle(app, win)
    assert [c[0] for c in fake_session.calls] == ["ram_test"]
    win.close()
