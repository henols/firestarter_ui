"""The fit and split dialogs, and their actions in the main window."""

import os

import pytest

pytest.importorskip("PySide6.QtWidgets")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog  # noqa: E402

from firestarter_ui import dialogs  # noqa: E402
from firestarter_ui.fit_dialog import FitDialog, parse_hex  # noqa: E402
from firestarter_ui.split_dialog import SplitDialog, parse_size, plan_files  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def _no_min_max(widget):
    flags = widget.windowFlags()
    assert flags & Qt.WindowCloseButtonHint
    assert not flags & Qt.WindowMinimizeButtonHint
    assert not flags & Qt.WindowMaximizeButtonHint


def _window_with_chip(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    win._load_chips()
    win.set_chip(next(c for c in win.chips if c.part == "W27C512"))
    return win


def _open(monkeypatch, win, tmp_path, data, name="rom.bin"):
    path = tmp_path / name
    path.write_bytes(data)
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *a, **k: (str(path), ""))
    win.open_file()


def _answer(monkeypatch, cls, answer, setup=None):
    shown = []

    def run(self):
        shown.append(self)
        if setup:
            setup(self)
        return answer

    monkeypatch.setattr(cls, "exec", run)
    return shown


# ---- fit dialog ----


def test_parse_hex():
    assert parse_hex("ff") == 0xFF
    assert parse_hex("0x10") == 0x10
    assert parse_hex("") is None
    assert parse_hex("zz") is None


def test_fit_dialog_pads_a_short_file_by_default(app):
    dlg = FitDialog(b"\x01\x02", "a.bin", "27C16", 4)
    _no_min_max(dlg)
    assert dlg.pad.isChecked()
    assert dlg.ok.isEnabled()
    assert dlg.result_data() == b"\x01\x02\xff\xff"
    assert "2 bytes are filled with FF" in dlg.summary.text()


def test_fit_dialog_truncates_a_long_file_by_default(app):
    dlg = FitDialog(bytes(range(8)), "a.bin", "27C16", 4)
    assert dlg.truncate.isChecked()
    assert not dlg.offset.isEnabled()
    assert dlg.result_data() == bytes(range(4))
    assert "last 4 bytes of the file are cut off" in dlg.summary.text()


def test_fit_dialog_offset_and_fill(app):
    dlg = FitDialog(b"\x01\x02", "a.bin", "27C16", 6)
    dlg.offset.setText("0x2")
    dlg.fill.setText("00")
    assert dlg.result_data() == b"\x00\x00\x01\x02\x00\x00"


@pytest.mark.parametrize(
    "field,text",
    [
        ("offset", "4"),
        ("offset", "xyz"),
        ("offset", "-1"),
        ("offset", "-0x2"),
        ("offset", "1_0"),
        ("fill", "100"),
        ("fill", "-1"),
    ],
)
def test_fit_dialog_refuses_bad_input(app, field, text):
    dlg = FitDialog(b"\x01", "a.bin", "27C16", 4)
    getattr(dlg, field).setText(text)
    assert not dlg.ok.isEnabled()
    assert dlg.values() is None


# ---- open with a size that is not the chip size ----


def test_open_a_short_file_and_fit_it(app, monkeypatch, tmp_path):
    win = _window_with_chip(app)
    size = win.current_chip().size
    shown = _answer(monkeypatch, FitDialog, QDialog.Accepted)
    _open(monkeypatch, win, tmp_path, b"\x01\x02")
    assert len(shown) == 1
    assert bytes(win.hex.data()) == b"\x01\x02" + b"\xff" * (size - 2)
    assert "rom.bin (fitted)" in win.file_label.text()
    assert not win.fit_act.isEnabled()
    win.close()


def test_open_a_short_file_and_keep_it(app, monkeypatch, tmp_path):
    win = _window_with_chip(app)
    _answer(monkeypatch, FitDialog, QDialog.Rejected)
    _open(monkeypatch, win, tmp_path, b"\x01\x02")
    assert bytes(win.hex.data()) == b"\x01\x02"
    assert win.fit_act.isEnabled()
    assert win.split_act.isEnabled()
    win.close()


def test_open_a_chip_sized_file_does_not_ask(app, monkeypatch, tmp_path):
    win = _window_with_chip(app)
    shown = _answer(monkeypatch, FitDialog, QDialog.Accepted)
    _open(monkeypatch, win, tmp_path, bytes(win.current_chip().size))
    assert shown == []
    assert not win.fit_act.isEnabled()
    win.close()


def test_open_without_a_chip_does_not_ask(app, monkeypatch, tmp_path):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    shown = _answer(monkeypatch, FitDialog, QDialog.Accepted)
    _open(monkeypatch, win, tmp_path, b"\x01\x02")
    assert shown == []
    assert bytes(win.hex.data()) == b"\x01\x02"
    assert not win.fit_act.isEnabled()
    win.close()


def test_fit_action_fits_the_buffer_later(app, monkeypatch, tmp_path):
    win = _window_with_chip(app)
    size = win.current_chip().size
    win._set_buffer(b"\x01\x02", "rom.bin")
    assert win.fit_act.isEnabled()

    def place(dlg):
        dlg.offset.setText("10")

    _answer(monkeypatch, FitDialog, QDialog.Accepted, place)
    win._fit_buffer()
    data = bytes(win.hex.data())
    assert len(data) == size
    assert data[0x10:0x12] == b"\x01\x02"
    assert "rom.bin (fitted)" in win.file_label.text()
    win.close()


# ---- split ----


def test_parse_size():
    assert parse_size("0x8000") == 0x8000
    assert parse_size("32768") == 32768
    assert parse_size("0") is None
    assert parse_size("x") is None


def test_plan_files_parts():
    plan = plan_files(bytes(range(6)), "rom", 4, False)
    assert plan == [("rom_0.bin", bytes(range(4))), ("rom_1.bin", b"\x04\x05\xff\xff")]


def test_plan_files_one_part_has_no_number():
    assert plan_files(bytes(4), "rom", 4, False) == [("rom.bin", bytes(4))]


def test_plan_files_even_odd():
    plan = plan_files(bytes(range(8)), "rom", 2, True)
    assert [n for n, _ in plan] == [
        "rom_even_0.bin",
        "rom_even_1.bin",
        "rom_odd_0.bin",
        "rom_odd_1.bin",
    ]
    assert plan[0][1] == b"\x00\x02"
    assert plan[2][1] == b"\x01\x03"


def test_plan_files_even_odd_one_part_each():
    assert [n for n, _ in plan_files(bytes(range(4)), "rom", 2, True)] == [
        "rom_even.bin",
        "rom_odd.bin",
    ]


def test_split_dialog_preview_and_ok(app, tmp_path):
    dlg = SplitDialog(bytes(8), "rom", 4, str(tmp_path))
    _no_min_max(dlg)
    assert dlg.part_size.text() == "0x4"
    assert [dlg.preview.item(i).text() for i in range(dlg.preview.count())] == [
        "rom_0.bin · 4 bytes",
        "rom_1.bin · 4 bytes",
    ]
    assert dlg.ok.isEnabled()
    dlg.interleave.setCurrentIndex(1)
    assert dlg.preview.count() == 2
    assert dlg.preview.item(0).text().startswith("rom_even.bin")
    dlg.part_size.setText("")
    assert not dlg.ok.isEnabled()
    assert dlg.files() == []


def test_split_action_saves_the_parts(app, monkeypatch, tmp_path):
    win = _window_with_chip(app)
    size = win.current_chip().size
    data = bytes(range(256)) * (size * 2 // 256)
    win._set_buffer(data, "big.bin", "big")

    def setup(dlg):
        assert dlg.part_size.text() == f"{size:#x}"
        assert dlg.base.text() == "big"
        dlg.folder.setText(str(tmp_path))

    _answer(monkeypatch, SplitDialog, QDialog.Accepted, setup)
    win._split_buffer()
    assert (tmp_path / "big_0.bin").read_bytes() == data[:size]
    assert (tmp_path / "big_1.bin").read_bytes() == data[size:]
    assert bytes(win.hex.data()) == data
    win.close()


def test_split_action_asks_before_it_replaces_files(app, monkeypatch, tmp_path):
    win = _window_with_chip(app)
    win._set_buffer(bytes(range(4)), "rom.bin", "rom")
    (tmp_path / "rom_even.bin").write_bytes(b"old")

    def setup(dlg):
        dlg.folder.setText(str(tmp_path))
        dlg.part_size.setText("2")
        dlg.interleave.setCurrentIndex(1)

    _answer(monkeypatch, SplitDialog, QDialog.Accepted, setup)
    asked = []
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: asked.append(k) or False)
    win._split_buffer()
    assert asked == [{"danger": True}]
    assert (tmp_path / "rom_even.bin").read_bytes() == b"old"
    assert not (tmp_path / "rom_odd.bin").exists()

    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: True)
    win._split_buffer()
    assert (tmp_path / "rom_even.bin").read_bytes() == b"\x00\x02"
    assert (tmp_path / "rom_odd.bin").read_bytes() == b"\x01\x03"
    win.close()


def test_split_action_needs_data(app):
    from firestarter_ui.app import MainWindow

    win = MainWindow()
    assert not win.split_act.isEnabled()
    assert not win.fit_act.isEnabled()
    win.close()
