"""Firestarter desktop application: main window and entry point."""

from __future__ import annotations

import os
import sys
import tempfile
import time
from collections.abc import Callable
from html import escape

from PySide6.QtCore import QSettings, Qt, QTimer
from PySide6.QtGui import QAction, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTableView,
    QTextEdit,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from firestarter_ui import theme
from firestarter_ui.chips import (
    ALL,
    Chip,
    ChipFilter,
    ChipModel,
    format_size,
    load_chips,
)
from firestarter_ui.hexview import HexView
from firestarter_ui.runner import Runner, classify

LOG_COLORS = {"error": "#e5484d", "warn": "#f5a524", "ok": "#30a46c", "info": None}


class LogPanel(QWidget):
    def __init__(self) -> None:
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        bar = QHBoxLayout()
        bar.addWidget(QLabel("<b>Log</b>"))
        bar.addStretch()
        self.filter = QComboBox()
        self.filter.addItems(["All", "Warnings+", "Errors"])
        self.filter.currentIndexChanged.connect(self._refilter)
        clear = QPushButton("Clear")
        clear.clicked.connect(self.clear)
        save = QPushButton("Save…")
        save.clicked.connect(self._save)
        for w in (self.filter, clear, save):
            bar.addWidget(w)
        lay.addLayout(bar)
        self.view = QTextEdit()
        self.view.setReadOnly(True)
        self.view.setLineWrapMode(QTextEdit.NoWrap)
        font = self.view.font()
        font.setFamily("monospace")
        font.setStyleHint(font.StyleHint.Monospace)
        self.view.setFont(font)
        lay.addWidget(self.view)
        self._lines: list[tuple[str, str, str]] = []

    def add(self, text: str, level: str | None = None, stamp: str | None = None) -> None:
        level = level or classify(text)
        stamp = stamp or time.strftime("%H:%M:%S")
        self._lines.append((stamp, level, text))
        if self._visible(level):
            self._append(stamp, level, text)

    def _visible(self, level: str) -> bool:
        mode = self.filter.currentIndex()
        return (
            mode == 0
            or (mode == 1 and level in ("warn", "error"))
            or (mode == 2 and level == "error")
        )

    def _append(self, stamp: str, level: str, text: str) -> None:
        color = LOG_COLORS.get(level)
        body = escape(text)
        if color:
            body = f'<span style="color:{color}">{body}</span>'
        self.view.append(f'<span style="color:#8b92a3">{stamp}</span>&nbsp; {body}')

    def _refilter(self) -> None:
        self.view.clear()
        for stamp, level, text in self._lines:
            if self._visible(level):
                self._append(stamp, level, text)

    def clear(self) -> None:
        self._lines.clear()
        self.view.clear()

    def _save(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save log", "firestarter.log")
        if path:
            with open(path, "w") as fh:
                fh.write("\n".join(f"{s} {t}" for s, _, t in self._lines) + "\n")


class ChipCard(QFrame):
    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("card")
        lay = QVBoxLayout(self)
        self.title = QLabel("Select a chip")
        self.title.setObjectName("title")
        self.sub = QLabel("Search the list on the left and pick the chip in your socket.")
        self.sub.setObjectName("muted")
        self.sub.setWordWrap(True)
        lay.addWidget(self.title)
        lay.addWidget(self.sub)
        self.grid = QGridLayout()
        lay.addLayout(self.grid)
        self._chip: Chip | None = None

    def show_chip(self, chip: Chip | None) -> None:
        self._chip = chip
        while self.grid.count():
            w = self.grid.takeAt(0).widget()
            w.setParent(None)
            w.deleteLater()
        if chip is None:
            self.title.setText("Select a chip")
            return
        self.title.setText(chip.part)
        extra = chip.aliases.replace(",", ", ")
        self.sub.setText(
            f"{chip.manufacturer} · {chip.kind}" + (f" · also {extra}" if "," in extra else "")
        )
        facts = [
            ("Capacity", format_size(chip.size)),
            ("Pins", f"DIP-{chip.pins}"),
            ("VCC / VPP", f"{chip.vcc_mv / 1000:g} V / {chip.vpp_mv / 1000:g} V"),
            ("Pinout", chip.pinout),
            ("Protocol", f"0x{chip.protocol:02X}"),
            ("Support", chip.status or "-"),
        ]
        for i, (k, v) in enumerate(facts):
            key = QLabel(k)
            key.setObjectName("muted")
            self.grid.addWidget(key, i // 3 * 2, i % 3)
            self.grid.addWidget(QLabel(f"<b>{escape(v)}</b>"), i // 3 * 2 + 1, i % 3)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Firestarter")
        self.resize(1360, 860)
        self.settings = QSettings("firestarter", "firestarter-gui")
        self.runner = Runner(self)
        self.runner.line.connect(self._on_line)
        self.runner.progress.connect(lambda v: self.progress.setValue(v))
        self.runner.started.connect(lambda a: self.log.add("$ " + " ".join(a), "info"))
        self.runner.finished.connect(self._on_finished)
        self._after: Callable[[], None] | None = None
        self._tmpdir = tempfile.TemporaryDirectory(prefix="firestarter-gui-")
        self._file: str | None = None

        self._build_actions()
        self._build_ui()
        self.log.add("Loading chip database…", "info")
        QTimer.singleShot(0, self._load_chips)
        self._refresh_ports()
        self._set_enabled()

    # ---- construction -------------------------------------------------
    def _build_actions(self) -> None:
        def act(text, slot, key=None):
            a = QAction(text, self)
            a.triggered.connect(slot)
            if key:
                a.setShortcut(QKeySequence(key))
            return a

        m = self.menuBar().addMenu("&File")
        m.addAction(act("&Open binary…", self.open_file, "Ctrl+O"))
        self.save_act = act("&Save binary as…", self.save_file, "Ctrl+S")
        m.addAction(self.save_act)
        m.addSeparator()
        m.addAction(act("&Quit", self.close, "Ctrl+Q"))
        v = self.menuBar().addMenu("&View")
        v.addAction(act("Focus chip search", lambda: self.search.setFocus(), "Ctrl+K"))
        v.addAction(act("Go to address…", self.goto_address, "Ctrl+G"))
        v.addAction(act("Find bytes…", self.find_bytes, "Ctrl+F"))
        v.addAction(act("Toggle dark / light", self.toggle_theme))
        t = self.menuBar().addMenu("&Tools")
        self.info_act = act("Chip info…", self.show_chip_info, "Ctrl+I")
        t.addAction(self.info_act)
        t.addAction(act("Compare with file…", self.compare_file))
        t.addAction(act("Clear comparison", lambda: self.hex.set_compare(None)))

    def _build_ui(self) -> None:
        # left: chip browser
        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(12, 12, 6, 12)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search chips — e.g. 27c256, atmel, flash…   (Ctrl+K)")
        self.search.setClearButtonEnabled(True)
        ll.addWidget(self.search)
        frow = QHBoxLayout()
        self.kind = QComboBox()
        self.pins = QComboBox()
        frow.addWidget(self.kind)
        frow.addWidget(self.pins)
        ll.addLayout(frow)
        self.table = QTableView()
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableView.SelectRows)
        self.table.setSelectionMode(QTableView.SingleSelection)
        self.table.setEditTriggers(QTableView.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.setShowGrid(False)
        self.table.setSortingEnabled(True)
        self.table.horizontalHeader().setStretchLastSection(True)
        ll.addWidget(self.table)
        self.count = QLabel()
        self.count.setObjectName("muted")
        ll.addWidget(self.count)

        # right: device bar, chip card, hex, log
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(6, 12, 12, 12)
        dev = QHBoxLayout()
        dev.addWidget(QLabel("Programmer"))
        self.port = QComboBox()
        self.port.setMinimumWidth(220)
        dev.addWidget(self.port)
        refresh = QToolButton()
        refresh.setText("⟳")
        refresh.setToolTip("Rescan serial ports")
        refresh.clicked.connect(self._refresh_ports)
        dev.addWidget(refresh)
        hw = QPushButton("Hardware info")
        hw.clicked.connect(lambda: self.run(["hw"]))
        dev.addWidget(hw)
        dev.addStretch()
        theme_btn = QToolButton()
        theme_btn.setText("◐")
        theme_btn.setToolTip("Toggle dark / light")
        theme_btn.clicked.connect(self.toggle_theme)
        dev.addWidget(theme_btn)
        rl.addLayout(dev)

        self.card = ChipCard()
        rl.addWidget(self.card)

        acts = QHBoxLayout()
        self.btns: dict[str, QPushButton] = {}
        for key, label, name in [
            ("read", "Read chip", "primary"),
            ("write", "Write to chip", ""),
            ("verify", "Verify", ""),
            ("blank", "Blank check", ""),
            ("id", "Chip ID", ""),
            ("erase", "Erase", "danger"),
        ]:
            b = QPushButton(label)
            if name:
                b.setObjectName(name)
            b.clicked.connect(getattr(self, f"do_{key}"))
            self.btns[key] = b
            acts.addWidget(b)
        self.info_btn = QPushButton("Chip info")
        self.info_btn.clicked.connect(self.show_chip_info)
        acts.addWidget(self.info_btn)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self.runner.cancel)
        self.cancel_btn.hide()
        acts.addWidget(self.cancel_btn)
        acts.addStretch()
        self.force = QPushButton("Force")
        self.force.setCheckable(True)
        self.force.setToolTip("Pass --force: continue even if the chip ID or VPP check fails")
        acts.addWidget(self.force)
        rl.addLayout(acts)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setRange(0, 100)
        rl.addWidget(self.progress)

        hexbox = QWidget()
        hl = QVBoxLayout(hexbox)
        hl.setContentsMargins(0, 0, 0, 0)
        hbar = QHBoxLayout()
        hbar.addWidget(QLabel("<b>Binary</b>"))
        self.file_label = QLabel("no data")
        self.file_label.setObjectName("muted")
        hbar.addWidget(self.file_label)
        hbar.addStretch()
        for text, slot in [
            ("Open…", self.open_file),
            ("Save…", self.save_file),
            ("Go to…", self.goto_address),
            ("Find…", self.find_bytes),
            ("Compare…", self.compare_file),
            ("◀ diff", lambda: self.hex.next_diff(False)),
            ("diff ▶", lambda: self.hex.next_diff(True)),
        ]:
            b = QPushButton(text)
            b.clicked.connect(slot)
            hbar.addWidget(b)
        hl.addLayout(hbar)
        self.hex = HexView()
        self.hex.setObjectName("hex")
        self.hex.cursor_changed.connect(self._cursor)
        hl.addWidget(self.hex)
        self.log = LogPanel()

        vsplit = QSplitter(Qt.Vertical)
        vsplit.addWidget(hexbox)
        vsplit.addWidget(self.log)
        vsplit.setSizes([520, 200])
        rl.addWidget(vsplit, 1)

        hsplit = QSplitter()
        hsplit.addWidget(left)
        hsplit.addWidget(right)
        hsplit.setSizes([540, 820])
        hsplit.setStretchFactor(1, 1)
        self.setCentralWidget(hsplit)
        self.pos_label = QLabel("")
        self.statusBar().addPermanentWidget(self.pos_label)
        self.statusBar().showMessage("Ready")

    def _load_chips(self) -> None:
        chips = load_chips()
        self.model = ChipModel(chips)
        self.proxy = ChipFilter()
        self.proxy.setSourceModel(self.model)
        self.table.setModel(self.proxy)
        self.table.sortByColumn(0, Qt.AscendingOrder)
        for i, w in enumerate((120, 130, 100, 70, 50)):
            self.table.setColumnWidth(i, w)
        kinds = sorted({c.kind for c in chips if c.kind})
        self.kind.addItems([ALL, *kinds])
        self.kind.setItemText(0, "All types")
        self.pins.addItems([ALL, *sorted({str(c.pins) for c in chips}, key=int)])
        self.pins.setItemText(0, "Any pin count")
        self.search.textChanged.connect(self._filter)
        self.kind.currentIndexChanged.connect(self._filter)
        self.pins.currentIndexChanged.connect(self._filter)
        self.table.selectionModel().selectionChanged.connect(self._selected)
        self._filter()
        self.log.add(f"{len(chips)} chips loaded", "ok")
        last = self.settings.value("chip")
        if last:
            self.search.setText(str(last))
        self.search.setFocus()

    # ---- state --------------------------------------------------------
    def current_chip(self) -> Chip | None:
        sel = self.table.selectionModel().selectedRows() if self.table.model() else []
        if not sel:
            return None
        return self.model.chip_at(self.proxy.mapToSource(sel[0]).row())

    def _filter(self) -> None:
        self.proxy.set_text(self.search.text())
        self.proxy.set_kind(ALL if self.kind.currentIndex() <= 0 else self.kind.currentText())
        self.proxy.set_pins(ALL if self.pins.currentIndex() <= 0 else self.pins.currentText())
        self.count.setText(f"{self.proxy.rowCount()} of {self.model.rowCount()} chips")
        if self.proxy.rowCount() and not self.table.selectionModel().hasSelection():
            self.table.selectRow(0)
        if self.search.text():
            self.settings.setValue("chip", self.search.text())

    def _selected(self) -> None:
        chip = self.current_chip()
        self.card.show_chip(chip)
        self._set_enabled()

    def show_chip_info(self) -> None:
        from firestarter.database import EpromDatabase

        from firestarter_ui.eprom_info_dialog import show_eprom_info

        chip = self.current_chip()
        if chip is None:
            return
        if show_eprom_info(EpromDatabase(), chip.cli_name, self) is None:
            QMessageBox.warning(self, "Chip info", f"No data for {chip.cli_name}.")

    def _set_enabled(self) -> None:
        busy = self.runner.busy()
        have_chip = self.current_chip() is not None if hasattr(self, "model") else False
        for key, b in self.btns.items():
            b.setEnabled(
                have_chip
                and not busy
                and (key in ("read", "id", "blank", "erase") or bool(self.hex.data()))
            )
        self.info_btn.setEnabled(have_chip)
        self.info_act.setEnabled(have_chip)
        self.cancel_btn.setVisible(busy)
        self.save_act.setEnabled(bool(self.hex.data()))

    def _refresh_ports(self) -> None:
        from serial.tools import list_ports

        keep = self.port.currentData() or self.settings.value("port")
        self.port.clear()
        self.port.addItem("Auto-detect", None)
        for p in list_ports.comports():
            self.port.addItem(f"{p.device} — {p.description}", p.device)
        i = self.port.findData(keep)
        self.port.setCurrentIndex(max(i, 0))

    # ---- running operations ------------------------------------------
    def run(self, args: list[str], after=None) -> None:
        port = self.port.currentData()
        self.settings.setValue("port", port)
        self.progress.setValue(0)
        self._after = after
        if self.runner.run(args, port):
            self.statusBar().showMessage("Working…")
            self._set_enabled()

    def _on_line(self, text: str) -> None:
        self.log.add(text)

    def _on_finished(self, code: int, cancelled: bool) -> None:
        ok = code == 0 and not cancelled
        self.progress.setValue(100 if ok else 0)
        self.log.add(
            "Done" if ok else "Cancelled" if cancelled else f"Failed (exit {code})",
            "ok" if ok else "error",
        )
        self.statusBar().showMessage("Done" if ok else "Failed — see log")
        after, self._after = self._after, None
        if ok and after:
            after()
        self._set_enabled()

    def _args(self, *base: str, force_ok=True) -> list[str]:
        args = list(base)
        if force_ok and self.force.isChecked():
            args.append("--force")
        return args

    def _staged_file(self) -> str:
        path = os.path.join(self._tmpdir.name, "buffer.bin")
        with open(path, "wb") as fh:
            fh.write(self.hex.data())
        return path

    def do_read(self) -> None:
        chip = self.current_chip()
        out = os.path.join(self._tmpdir.name, "read.bin")
        if os.path.exists(out):
            os.remove(out)
        self.run(
            self._args("read", chip.cli_name, out),
            after=lambda: self._loaded(out, f"{chip.part} (read)"),
        )

    def do_write(self) -> None:
        chip = self.current_chip()
        n = len(self.hex.data())
        if (
            QMessageBox.question(
                self,
                "Write chip",
                f"Write {n} bytes to {chip.part}?\nThe chip contents will be overwritten.",
            )
            != QMessageBox.Yes
        ):
            return
        self.run(self._args("write", chip.cli_name, self._staged_file(), "--verify"))

    def do_verify(self) -> None:
        self.run(self._args("verify", self.current_chip().cli_name, self._staged_file()))

    def do_blank(self) -> None:
        self.run(self._args("blank", self.current_chip().cli_name))

    def do_id(self) -> None:
        self.run(self._args("id", self.current_chip().cli_name))

    def do_erase(self) -> None:
        chip = self.current_chip()
        if (
            QMessageBox.warning(
                self,
                "Erase chip",
                f"Erase {chip.part}? This cannot be undone.",
                QMessageBox.Yes | QMessageBox.Cancel,
                QMessageBox.Cancel,
            )
            != QMessageBox.Yes
        ):
            return
        self.run(self._args("erase", chip.cli_name))

    # ---- binary handling ---------------------------------------------
    def _loaded(self, path: str, label: str) -> None:
        if not os.path.exists(path):
            self.log.add("No data file was produced", "error")
            return
        with open(path, "rb") as fh:
            data = fh.read()
        self.hex.set_data(data)
        self.file_label.setText(f"{label} · {len(data):,} bytes")
        self._set_enabled()

    def open_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Open binary",
            str(self.settings.value("dir", "")),
            "Binary (*.bin *.rom *.eprom *.img);;All files (*)",
        )
        if path:
            self.settings.setValue("dir", os.path.dirname(path))
            self._loaded(path, os.path.basename(path))
            self.log.add(f"Opened {path}", "info")

    def save_file(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Save binary", str(self.settings.value("dir", "")) + "/dump.bin"
        )
        if path:
            with open(path, "wb") as fh:
                fh.write(self.hex.data())
            self.log.add(f"Saved {len(self.hex.data()):,} bytes to {path}", "ok")

    def compare_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Compare with…")
        if path:
            with open(path, "rb") as fh:
                self.hex.set_compare(fh.read())
            n = len(self.hex.diff_offsets())
            self.log.add(
                f"Compared with {os.path.basename(path)}: {n} differing byte(s)",
                "ok" if n == 0 else "warn",
            )

    def goto_address(self) -> None:
        text, ok = QInputDialog.getText(
            self, "Go to address", "Address (hex like 0x1F00, or decimal):"
        )
        if ok and text.strip():
            try:
                self.hex.goto(int(text, 0))
            except ValueError:
                self.statusBar().showMessage("Not a valid address")

    def find_bytes(self) -> None:
        text, ok = QInputDialog.getText(
            self, "Find", 'Hex bytes (e.g. DE AD BE EF) or text in quotes ("BASIC"):'
        )
        if not ok or not text.strip():
            return
        t = text.strip()
        try:
            needle = (
                t[1:-1].encode()
                if t[0] == t[-1] == '"' and len(t) > 1
                else bytes.fromhex(t.replace("0x", "").replace(" ", ""))
            )
        except ValueError:
            self.statusBar().showMessage("Not valid hex")
            return
        if not self.hex.find(needle):
            self.statusBar().showMessage("Not found")

    def _cursor(self, offset: int, length: int) -> None:
        if length < 0:
            self.pos_label.setText("")
            return
        data = self.hex.data()
        rel = offset - 0
        value = data[rel] if rel < len(data) else 0
        self.pos_label.setText(
            f"0x{offset:X} ({offset})   value 0x{value:02X} / {value} / {value:08b}   sel {length}"
        )

    def toggle_theme(self) -> None:
        name = "light" if self.settings.value("theme", "dark") == "dark" else "dark"
        self.settings.setValue("theme", name)
        theme.apply(QApplication.instance(), name)  # type: ignore[arg-type]

    def closeEvent(self, e) -> None:  # noqa: N802
        self.runner.cancel()
        self._tmpdir.cleanup()
        super().closeEvent(e)


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("Firestarter")
    theme.apply(app, str(QSettings("firestarter", "firestarter-gui").value("theme", "dark")))
    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
