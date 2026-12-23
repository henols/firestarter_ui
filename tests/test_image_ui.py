"""The main window's file handling: open, save, recent files, drag and drop."""

import os

import pytest

pytest.importorskip("PySide6.QtWidgets")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QMimeData, QPointF, Qt, QUrl  # noqa: E402
from PySide6.QtGui import QDragEnterEvent, QDropEvent  # noqa: E402
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog  # noqa: E402

from firestarter_ui import image_files, results  # noqa: E402
from firestarter_ui.app import MAX_RECENT, MainWindow  # noqa: E402
from firestarter_ui.chips import Chip  # noqa: E402
from firestarter_ui.fit_dialog import FitDialog  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def win(app, monkeypatch):
    shown: list[results.Result] = []
    monkeypatch.setattr(MainWindow, "show_result", lambda self, r: shown.append(r))
    w = MainWindow()
    w._set_recent([])
    w.shown = shown
    yield w
    w.close()


def _chip(size: int) -> Chip:
    return Chip(
        part="27C256",
        aliases="27C256",
        manufacturer="ATMEL",
        kind="EPROM",
        size=size,
        pins=28,
        vpp_mv=12500,
        vcc_mv=5000,
        pinout="DIP28_27256",
        protocol=7,
        cli_name="27C256",
    )


def _write(path, data: bytes) -> str:
    path.write_bytes(data)
    return str(path)


def _hex(*records: tuple[int, bytes]) -> bytes:
    lines = [image_files._ihex_line(0, a, d) for a, d in records] + [":00000001FF"]
    return ("\n".join(lines) + "\n").encode()


def test_open_hex_fills_gaps(win, tmp_path):
    path = _write(tmp_path / "rom.hex", _hex((0x10, b"\x01\x02"), (0x20, b"\x03")))
    assert win.load_path(path)
    data = win.hex.data()
    assert data == b"\xff" * 0x10 + b"\x01\x02" + b"\xff" * 14 + b"\x03"
    assert "Intel HEX" in win.file_label.text()
    assert "0x000010–0x000020" in win.file_label.text()
    assert win.shown == []
    assert win._recent_files() == [os.path.abspath(path)]


def _answer_fit(monkeypatch, answer) -> list:
    shown = []

    def run(self):
        shown.append(self)
        return answer

    monkeypatch.setattr(FitDialog, "exec", run)
    return shown


def test_open_outside_the_chip_warns(win, tmp_path, monkeypatch):
    asked = _answer_fit(monkeypatch, QDialog.Rejected)
    win._chip = _chip(0x8000)
    path = _write(tmp_path / "rom.hex", _hex((0x7FFF, b"\x01\x02")))
    assert win.load_path(path)
    assert len(asked) == 1
    assert len(win.shown) == 1
    r = win.shown[0]
    assert r.level == results.WARN and r.first_range == (0x8000, 0x8000)
    assert len(win.hex.data()) == 0x8001


def test_open_hex_and_fit_it(win, tmp_path, monkeypatch):
    asked = _answer_fit(monkeypatch, QDialog.Accepted)
    win._chip = _chip(0x8000)
    path = _write(tmp_path / "rom.hex", _hex((0x10, b"\x01\x02")))
    assert win.load_path(path)
    assert len(asked) == 1
    assert win.shown == []
    assert win.hex.data() == b"\xff" * 0x10 + b"\x01\x02" + b"\xff" * (0x8000 - 0x12)
    assert "rom.hex (fitted)" in win.file_label.text()


def test_bad_file_keeps_the_buffer(win, tmp_path):
    win.load_path(_write(tmp_path / "a.bin", b"\x11\x22"))
    assert not win.load_path(_write(tmp_path / "bad.hex", b":0300300002337A1F\n"))
    assert win.hex.data() == b"\x11\x22"
    assert [r.level for r in win.shown] == [results.ERROR]
    assert "Line 1" in win.shown[0].details[0]


def test_save_s19_round_trip(win, tmp_path, monkeypatch):
    data = bytes(range(256)) * 4
    win.load_path(_write(tmp_path / "a.bin", data))
    target = str(tmp_path / "out.s19")
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (target, ""))
    win.save_file_as()
    assert open(target, "rb").read().startswith(b"S0")
    win.load_path(_write(tmp_path / "b.bin", b""))
    assert win.load_path(target)
    assert win.hex.data() == data


def test_save_adds_the_filter_extension(win, tmp_path, monkeypatch):
    win.load_path(_write(tmp_path / "a.bin", b"\x01"))
    hex_filter = image_files.SAVE_FILTERS[1][0]
    target = str(tmp_path / "out")
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (target, hex_filter))
    win.save_file_as()
    assert image_files.load(target + ".hex").data == b"\x01"


def test_recent_files_order_and_limit(win, tmp_path):
    paths = [str(tmp_path / f"f{i}.bin") for i in range(MAX_RECENT + 2)]
    for p in paths:
        win._add_recent(p)
    win._add_recent(paths[3])
    recent = win._recent_files()
    assert len(recent) == MAX_RECENT
    assert recent[0] == paths[3]
    assert recent[1] == paths[-1]
    assert len(set(recent)) == MAX_RECENT
    again = MainWindow()
    assert again._recent_files() == recent
    again.close()


def test_recent_single_entry_survives(win, tmp_path):
    win._add_recent(str(tmp_path / "one.bin"))
    win.settings.sync()
    again = MainWindow()
    assert again._recent_files() == [str(tmp_path / "one.bin")]
    again.close()


def test_recent_menu_and_missing_file(win, tmp_path):
    present = _write(tmp_path / "here.bin", b"\x05")
    gone = str(tmp_path / "gone.bin")
    win._add_recent(present)
    win._add_recent(gone)
    win._fill_recent_menu()
    texts = [a.text() for a in win.recent_menu.actions() if not a.isSeparator()]
    assert texts[0].startswith("&1 gone.bin") and texts[-1] == "Clear list"
    win.open_recent(gone)
    assert win._recent_files() == [present]
    win.open_recent(present)
    assert win.hex.data() == b"\x05"
    win._clear_recent()
    win._fill_recent_menu()
    [empty] = win.recent_menu.actions()
    assert not empty.isEnabled()


def _mime(*paths: str) -> QMimeData:
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(p) for p in paths])
    return mime


def test_drop_one_file_opens_it(win, tmp_path):
    path = _write(tmp_path / "drop.s19", image_files.dump(b"\xaa\xbb", image_files.SREC, "x.s19"))
    mime = _mime(path)
    enter = QDragEnterEvent(
        QPointF(5, 5).toPoint(),
        Qt.DropAction.CopyAction,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    win.dragEnterEvent(enter)
    assert enter.isAccepted()
    drop = QDropEvent(
        QPointF(5, 5),
        Qt.DropAction.CopyAction,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    win.dropEvent(drop)
    assert win.hex.data() == b"\xaa\xbb"


def test_drag_of_two_files_is_ignored(win, tmp_path):
    a = _write(tmp_path / "a.bin", b"\x01")
    b = _write(tmp_path / "b.bin", b"\x02")
    mime = _mime(a, b)
    enter = QDragEnterEvent(
        QPointF(5, 5).toPoint(),
        Qt.DropAction.CopyAction,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    win.dragEnterEvent(enter)
    assert not enter.isAccepted()
    win.dropEvent(
        QDropEvent(
            QPointF(5, 5),
            Qt.DropAction.CopyAction,
            mime,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
        )
    )
    assert win.hex.data() == b""
