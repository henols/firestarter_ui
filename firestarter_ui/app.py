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
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTextEdit,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from firestarter_ui import pin_layout, programmers, theme
from firestarter_ui.chip_card import NO_VALUE, ChipCard, InfoCard
from firestarter_ui.chip_picker import ChipPicker
from firestarter_ui.chips import Chip, load_chips
from firestarter_ui.hexview import CompareView
from firestarter_ui.runner import Runner, classify

LOG_COLORS = {"error": "#e5484d", "warn": "#f5a524", "ok": "#30a46c", "info": None}
NO_PROGRAMMER_HINT = "Connect a programmer to USB and click ⟳."
NO_CHIP_HINT = "Click Search chips to find and select the chip in your socket."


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
        self._chip: Chip | None = None
        self.picker: ChipPicker | None = None
        self.programmers: list[programmers.Programmer] = []
        self.probe_thread: programmers.ProbeThread | None = None

        self._build_actions()
        self._build_ui()
        self.log.add("Loading chip database…", "info")
        QTimer.singleShot(0, self._load_chips)
        QTimer.singleShot(0, self._refresh_ports)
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
        v.addAction(act("Search chips…", self.open_chip_search, "Ctrl+K"))
        v.addAction(act("Go to address…", self.goto_address, "Ctrl+G"))
        v.addAction(act("Find bytes…", self.find_bytes, "Ctrl+F"))
        v.addAction(act("Toggle dark / light", self.toggle_theme))
        t = self.menuBar().addMenu("&Tools")
        self.info_act = act("Pin layout…", self.show_pin_layout, "Ctrl+I")
        t.addAction(self.info_act)
        t.addAction(act("Compare with file…", self.compare_file))
        t.addAction(act("Clear comparison", lambda: self.compare.set_reference(None)))

    def _build_ui(self) -> None:
        # right: device bar, chip card, hex, log
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(12, 12, 12, 12)
        dev = QHBoxLayout()
        dev.addWidget(QLabel("Programmer"))
        self.port = QComboBox()
        self.port.setMinimumWidth(220)
        self.port.setSizeAdjustPolicy(QComboBox.AdjustToContents)  # names with a mark fit
        dev.addWidget(self.port)
        self.port.currentIndexChanged.connect(self._show_programmer)
        self.port.activated.connect(self._programmer_picked)
        self.refresh_btn = QToolButton()
        self.refresh_btn.setText("⟳")
        self.refresh_btn.setToolTip("Find and probe the connected programmers")
        self.refresh_btn.clicked.connect(self._refresh_ports)
        dev.addWidget(self.refresh_btn)
        dev.addStretch()
        theme_btn = QToolButton()
        theme_btn.setText("◐")
        theme_btn.setToolTip("Toggle dark / light")
        theme_btn.clicked.connect(self.toggle_theme)
        dev.addWidget(theme_btn)
        rl.addLayout(dev)

        self.prog_card = InfoCard(NO_PROGRAMMER_HINT, "No programmer found", columns=5)
        rl.addWidget(self.prog_card)

        self.card = ChipCard(NO_CHIP_HINT, columns=5)
        self.search_btn = QPushButton("Search chips…")
        self.search_btn.setToolTip("Find the chip in your socket (Ctrl+K)")
        self.search_btn.setEnabled(False)
        self.search_btn.clicked.connect(self.open_chip_search)
        self.info_btn = QPushButton("Pin layout")
        self.info_btn.setToolTip("Show the pin layout of the chip (Ctrl+I)")
        self.info_btn.clicked.connect(self.show_pin_layout)
        self.card.head.addWidget(self.info_btn, 0, Qt.AlignVCenter)
        self.card.head.addWidget(self.search_btn, 0, Qt.AlignVCenter)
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
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self.runner.cancel)
        self.cancel_btn.hide()
        acts.addWidget(self.cancel_btn)
        acts.addStretch()
        self.force = QCheckBox("Force")
        self.force.setToolTip("Pass --force: go on even if the chip ID, VPP or VCC check fails")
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
        self.diff_btns: list[QPushButton] = []
        for text, slot in [
            ("Open…", self.open_file),
            ("Save…", self.save_file),
            ("Go to…", self.goto_address),
            ("Find…", self.find_bytes),
            ("Compare…", self.compare_file),
            ("◀ diff", lambda: self._jump_diff(False)),
            ("diff ▶", lambda: self._jump_diff(True)),
        ]:
            b = QPushButton(text)
            b.clicked.connect(slot)
            hbar.addWidget(b)
            if "diff" in text:
                b.setToolTip("Go to the previous / next byte that differs from the compare file")
                self.diff_btns.append(b)
        hl.addLayout(hbar)
        self.compare = CompareView()
        self.hex = self.compare.left
        self.compare.cursor_changed.connect(self._cursor)
        self.compare.reference_changed.connect(self._reference_changed)
        hl.addWidget(self.compare)
        self.log = LogPanel()

        vsplit = QSplitter(Qt.Vertical)
        vsplit.addWidget(hexbox)
        vsplit.addWidget(self.log)
        vsplit.setSizes([520, 200])
        rl.addWidget(vsplit, 1)

        self.setCentralWidget(right)
        self.pos_label = QLabel("")
        self.statusBar().addPermanentWidget(self.pos_label)
        self.statusBar().showMessage("Ready")

    def _load_chips(self) -> None:
        chips = load_chips()
        self.picker = ChipPicker(chips, self)
        self.picker.chosen.connect(self.set_chip)
        self.search_btn.setEnabled(True)
        self.log.add(f"{len(chips)} chips loaded", "ok")
        last = str(self.settings.value("chip") or "").lower()
        chip = next((c for c in chips if c.cli_name.lower() == last), None)
        if chip is not None:
            self.set_chip(chip)

    # ---- state --------------------------------------------------------
    def current_chip(self) -> Chip | None:
        return self._chip

    def open_chip_search(self) -> None:
        if self.picker is not None:
            self.picker.open_for(self._chip)

    def set_chip(self, chip: Chip | None) -> None:
        self._chip = chip
        self.card.show_chip(chip)
        if chip is not None:
            self.settings.setValue("chip", chip.cli_name)
        self._set_enabled()

    def show_pin_layout(self) -> None:
        chip = self.current_chip()
        if chip is None:
            return
        if pin_layout.show_pin_layout(chip, self) is None:
            QMessageBox.warning(self, "Pin layout", f"No pin layout for {chip.part}.")

    def _set_enabled(self) -> None:
        busy = self.runner.busy()
        probing = self.probing()  # the probe holds the ports
        have_chip = self.current_chip() is not None
        for key, b in self.btns.items():
            b.setEnabled(
                have_chip
                and not busy
                and not probing
                and (key in ("read", "id", "blank", "erase") or bool(self.hex.data()))
            )
        self.refresh_btn.setEnabled(not busy and not probing)
        self.info_btn.setEnabled(have_chip)
        self.force.setEnabled(not busy)
        self.info_act.setEnabled(have_chip)
        self.cancel_btn.setVisible(busy)
        self.save_act.setEnabled(bool(self.hex.data()))
        for b in self.diff_btns:
            b.setEnabled(self.compare.has_reference())

    def _reference_changed(self) -> None:
        self._set_enabled()
        self.statusBar().clearMessage()
        if self.hex.data():
            anchor, cursor = self.hex.cursor()
            self._cursor(cursor, abs(cursor - anchor) + 1)

    def _jump_diff(self, forward: bool) -> None:
        if not self.compare.has_reference():
            self.statusBar().showMessage("No comparison: click Compare… first")
            return
        target = self.compare.next_diff(forward)
        if target is None:
            self.statusBar().showMessage("No differences")
            return
        n = len(self.compare.diff_offsets())
        self.statusBar().showMessage(
            f"Difference {self.compare.diff_index(target):,} of {n:,} at 0x{target:X}"
        )

    # ---- programmers -------------------------------------------------
    def probing(self) -> bool:
        return self.probe_thread is not None

    def _refresh_ports(self) -> None:
        """Find the boards on USB (no port opened), list them, then probe each one."""
        if self.probing() or self.runner.busy():
            return
        keep = self.port.currentData() or self.settings.value("port")
        self.programmers = programmers.discover()
        self._fill_ports(keep)
        if not self.programmers:
            self.log.add("No programmer found", "warn")
            self._set_enabled()
            return
        self.log.add(f"Probing {len(self.programmers)} board(s)…", "info")
        thread = programmers.ProbeThread(self.programmers, self)
        thread.probed.connect(self._probed)
        thread.finished.connect(self._probe_done)
        self.probe_thread = thread
        self._set_enabled()
        thread.start()

    def _fill_ports(self, keep: str | None) -> None:
        self.port.blockSignals(True)
        self.port.clear()
        for p in self.programmers:
            self.port.addItem(self._port_text(p), p.port)
            self.port.setItemData(self.port.count() - 1, p.port, Qt.ToolTipRole)
        i = self.port.findData(keep)
        self.port.setCurrentIndex(max(i, 0) if self.programmers else -1)
        self.port.blockSignals(False)
        self._show_programmer()

    @staticmethod
    def _port_text(p: programmers.Programmer) -> str:
        if p.status == programmers.READY:
            return p.name
        return f"{p.name} — {programmers.LIST_MARK[p.status]}"

    def _probed(self, result: programmers.Programmer) -> None:
        self.programmers = programmers.number_duplicates(
            [result if p.port == result.port else p for p in self.programmers]
        )
        for i, p in enumerate(self.programmers):
            self.port.setItemText(i, self._port_text(p))
        self._show_programmer()
        done = next(p for p in self.programmers if p.port == result.port)
        if done.status == programmers.READY:
            self.log.add(
                f"{done.port}: {done.name}, firmware {done.fw_version} ({done.fw_board}), "
                f"{done.hw_revision or 'hardware revision unknown'}",
                "ok",
            )
        else:
            reason = f": {done.detail}" if done.detail else ""
            self.log.add(
                f"{done.port}: {done.usb_name}, {programmers.STATUS_TEXT[done.status]}{reason}",
                "warn",
            )

    def _probe_done(self) -> None:
        thread, self.probe_thread = self.probe_thread, None
        if thread is not None:
            thread.deleteLater()
        current = self.current_programmer()
        if current is None or not current.is_programmer:
            first = next((i for i, p in enumerate(self.programmers) if p.is_programmer), None)
            if first is not None:
                self.port.setCurrentIndex(first)
        self._set_enabled()

    def current_programmer(self) -> programmers.Programmer | None:
        port = self.port.currentData()
        return next((p for p in self.programmers if p.port == port), None)

    def _programmer_picked(self) -> None:
        port = self.port.currentData()
        if port:
            self.settings.setValue("port", port)

    def _show_programmer(self) -> None:
        p = self.current_programmer()
        if p is None:
            self.prog_card.clear()
            return
        hw, _, detected = (p.hw_revision or "").partition(", Detected HW: ")
        status = programmers.STATUS_TEXT[p.status]
        self.prog_card.set_info(
            p.name,
            p.port,
            [
                ("Firmware", p.fw_version or NO_VALUE),
                ("Board", p.fw_board or NO_VALUE),
                ("Hardware", hw or NO_VALUE),
                ("Detected", detected or hw or NO_VALUE),
                ("Status", status),
            ],
        )
        self.prog_card.setToolTip(p.detail)

    # ---- running operations ------------------------------------------
    def run(self, args: list[str], after=None) -> None:
        port = self.port.currentData()
        if port:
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
        self.compare.buffer_changed(label)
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
                self.compare.set_reference(fh.read(), os.path.basename(path))
            n = len(self.compare.diff_offsets())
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
        if offset < len(data):
            value = data[offset]
            text = f"0x{offset:X} ({offset})   value 0x{value:02X} / {value} / {value:08b}"
        else:
            text = f"0x{offset:X} ({offset})   value –"
        ref = self.compare.reference()
        if ref is not None:
            text += f"   compare 0x{ref[offset]:02X}" if offset < len(ref) else "   compare –"
        self.pos_label.setText(f"{text}   sel {length}")

    def toggle_theme(self) -> None:
        name = "light" if self.settings.value("theme", "dark") == "dark" else "dark"
        self.settings.setValue("theme", name)
        theme.apply(QApplication.instance(), name)  # type: ignore[arg-type]

    def closeEvent(self, e) -> None:  # noqa: N802
        if self.probe_thread is not None:
            self.probe_thread.requestInterruption()
            self.probe_thread.wait(10000)  # one port probe takes about 3 s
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
