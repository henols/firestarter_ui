"""Firestarter desktop application: main window and entry point."""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Callable
from dataclasses import replace
from typing import Any

from PySide6.QtCore import QSettings, Qt, QTimer
from PySide6.QtGui import QAction, QDragEnterEvent, QDropEvent, QGuiApplication, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QSplitter,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from firestarter_ui import (
    dialogs,
    erase_options,
    firmware_check,
    image_files,
    pin_layout,
    programmers,
    results,
    theme,
    worker,
    write_options,
)
from firestarter_ui.about import AboutDialog
from firestarter_ui.board_settings import BoardSettingsDialog
from firestarter_ui.chip_card import NO_VALUE, ChipCard, InfoCard
from firestarter_ui.chip_picker import ChipPicker
from firestarter_ui.chips import Chip, load_chips
from firestarter_ui.firmware_dialog import FirmwareDialog, install_board
from firestarter_ui.fit_dialog import FitDialog
from firestarter_ui.hexview import CompareView, parse_hex
from firestarter_ui.jumper_view import JumperView
from firestarter_ui.log_panel import LogBridge, LogPanel
from firestarter_ui.result_dialog import ResultDialog
from firestarter_ui.split_dialog import SplitDialog
from firestarter_ui.voltage_dialog import VoltageBridge, VoltageDialog
from firestarter_ui.write_options_dialog import WriteOptionsDialog

NO_PROGRAMMER_HINT = "Connect a programmer to USB and click ⟳."
NO_CHIP_HINT = "Click Search chips to find and select the chip in your socket."
Builder = Callable[[results.Run, Any], results.Result | None]  # None: no result dialog
RESTART_MS = 1500  # the wait for a board to start its new firmware before the ports are listed
OTHER_PORT = "\x00other"  # the data of the "Other port…" entry in the programmer list
MAX_RECENT = 8  # the files in File > Open recent


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Firestarter[*]")
        self.resize(1360, 860)
        self.settings = QSettings("firestarter", "firestarter-gui")
        self.worker: worker.OperationWorker | None = None
        self._build: Builder | None = None
        self._run: results.Run | None = None
        self._notices: list[tuple[str, str]] = []
        self._on_done: Callable[[bool], None] | None = None  # called when the operation ends
        self._op_ok = False
        self.board_dialog: BoardSettingsDialog | None = None
        self.firmware_dialog: FirmwareDialog | None = None
        self.voltage_dialog: VoltageDialog | None = None
        self._voltage_bridge = VoltageBridge(self)
        self._voltage_bridge.sample.connect(self._voltage_sample)
        self._voltage_reading: str | None = None  # the rail being read
        self._voltage_next: str | None = None  # the rail to read when the current reading ends
        self._voltage_last: Any = None  # the last VoltageSample of the reading
        self._rail_target: Any = None  # api.rail_target of the selected chip
        self._operations: Any = None  # api.chip_operations of the selected chip
        self.releases: list[Any] | None = None  # the firmware releases, newest first
        self.release_check: firmware_check.ReleaseCheck | None = None
        self._cancellable = True  # the running operation stops on Cancel
        self._started = 0.0
        self.result_dialog: ResultDialog | None = None
        self._closing = False
        self._path: str | None = None  # the file that Save writes to
        self._label = ""  # the name of the buffer in the binary bar
        self.db: Any = None  # the firestarter EpromDatabase, shared by the chip list and sessions
        self.chips: list[Chip] = []
        self._chip: Chip | None = None
        self._write_options = write_options.DEFAULT
        self.picker: ChipPicker | None = None
        self.programmers: list[programmers.Programmer] = []
        self.probe_thread: programmers.ProbeThread | None = None
        self._port_index = -1  # the programmer list entry to go back to from "Other port…"
        self._detach_log: Callable[[], None] | None = None  # set while the Debug log is on
        self._log_sizes: list[int] = []  # the split sizes before the log was collapsed
        self._label = ""  # the name of the buffer in the hex header
        self._stem = "image"  # the base name for the files made from the buffer

        self._build_ui()
        self._build_actions()  # the Edit menu uses the hex view
        self._restore_log()
        self.setAcceptDrops(True)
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
        m.addAction(act("&Open…", self.open_file, "Ctrl+O"))
        self.recent_menu = m.addMenu("Open &recent")
        self.recent_menu.aboutToShow.connect(self._fill_recent_menu)
        self.save_act = act("&Save", self.save_file, QKeySequence.Save)
        m.addAction(self.save_act)
        self.save_as_act = act("Save &as…", self.save_file_as, "Ctrl+Shift+S")
        m.addAction(self.save_as_act)
        m.addSeparator()
        m.addAction(act("&Quit", self.close, "Ctrl+Q"))
        e = self.menuBar().addMenu("&Edit")
        stack = self.hex.undo_stack
        # Own actions, not createUndoAction(): those stay enabled while an operation runs.
        self.undo_act = act("&Undo", self.hex.undo, QKeySequence.Undo)
        e.addAction(self.undo_act)
        self.redo_act = act("&Redo", self.hex.redo, QKeySequence.Redo)
        e.addAction(self.redo_act)
        stack.canUndoChanged.connect(self._undo_enabled)
        stack.canRedoChanged.connect(self._undo_enabled)
        e.addSeparator()
        self.paste_act = act("&Paste", self.paste_bytes, QKeySequence.Paste)
        e.addAction(self.paste_act)
        self.fill_act = act("&Fill selection…", self.fill_selection, "Ctrl+E")
        e.addAction(self.fill_act)
        stack.cleanChanged.connect(self._clean_changed)
        self.hex.data_edited.connect(self._edited)
        v = self.menuBar().addMenu("&View")
        v.addAction(act("Search chips…", self.open_chip_search, "Ctrl+K"))
        v.addAction(act("Go to address…", self.goto_address, "Ctrl+G"))
        v.addAction(act("Find bytes…", self.find_bytes, "Ctrl+F"))
        v.addAction(act("Toggle dark / light", self.toggle_theme))
        v.addSeparator()
        self.log_act = act("Show log", self._toggle_log, "Ctrl+L")
        self.log_act.setCheckable(True)
        self.log_act.setChecked(True)
        v.addAction(self.log_act)
        t = self.menuBar().addMenu("&Tools")
        self.info_act = act("Pin layout…", self.show_pin_layout, "Ctrl+I")
        t.addAction(self.info_act)
        self.board_act = act("Board settings…", self.open_board_settings)
        t.addAction(self.board_act)
        t.addAction(act("Adjust voltage…", self.open_voltage))
        self.fw_act = act("Firmware…", self.open_firmware)
        t.addAction(self.fw_act)
        t.addAction(act("Compare with file…", self.compare_file))
        t.addAction(act("Clear comparison", lambda: self.compare.set_reference(None)))
        t.addSeparator()
        self.fit_act = act("Fit binary to chip…", self._fit_buffer)
        t.addAction(self.fit_act)
        self.split_act = act("Split binary…", self._split_buffer)
        t.addAction(self.split_act)
        h = self.menuBar().addMenu("&Help")
        h.addAction(act("About Firestarter…", self.show_about))

    def _build_ui(self) -> None:
        # right: programmer card, chip card, hex, log
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(12, 12, 12, 12)
        pick = QHBoxLayout()
        self.port = QComboBox()
        self.port.setToolTip("Programmer")
        # The list fills the name block; the open list is as wide as the longest name.
        self.port.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        pick.addWidget(self.port)
        self.port.currentIndexChanged.connect(self._show_programmer)
        self.port.activated.connect(self._programmer_picked)
        self.refresh_btn = QToolButton()
        self.refresh_btn.setText("⟳")
        self.refresh_btn.setToolTip("Find and probe the connected programmers")
        self.refresh_btn.clicked.connect(self._refresh_ports)
        pick.addWidget(self.refresh_btn)

        self.prog_card = InfoCard(NO_PROGRAMMER_HINT, "No programmer found", columns=5)
        self.prog_card.name_box.insertLayout(0, pick)
        self.jumpers = JumperView()
        self.prog_card.head.addWidget(self.jumpers, 0, Qt.AlignVCenter)
        self.board_btn = QPushButton("Board settings…")
        self.board_btn.setToolTip(
            "Show and change what the board stores: revision, R1/R2, reference"
        )
        self.board_btn.clicked.connect(self.open_board_settings)
        self.prog_card.head.addWidget(self.board_btn, 0, Qt.AlignVCenter)
        self.voltage_btn = QPushButton("Voltage…")
        self.voltage_btn.clicked.connect(self.open_voltage)
        self.prog_card.head.addWidget(self.voltage_btn, 0, Qt.AlignVCenter)
        self.fw_btn = QPushButton("Firmware…")
        self.fw_btn.setToolTip("Install or update the firmware of the board")
        self.fw_btn.clicked.connect(self.open_firmware)
        self.prog_card.head.addWidget(self.fw_btn, 0, Qt.AlignVCenter)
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
            ("read", "Read chip", ""),
            ("write", "Write to chip", ""),
            ("verify", "Verify", ""),
            ("blank", "Blank check", ""),
            ("id", "Chip ID", ""),
            ("ram_test", "RAM test", ""),
            ("erase", "Erase", "danger"),
        ]:
            b = QPushButton(label)
            if name:
                b.setObjectName(name)
            b.clicked.connect(getattr(self, f"do_{key}"))
            self.btns[key] = b
            acts.addWidget(b)
            if key == "write":
                self.write_opts_btn = QPushButton("Advanced…")
                self.write_opts_btn.setToolTip("Write options for the selected chip")
                self.write_opts_btn.clicked.connect(self.edit_write_options)
                acts.addWidget(self.write_opts_btn)
        self.btns["ram_test"].setToolTip(
            "Test an SRAM with March C-. The test overwrites every cell."
        )
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self.cancel_operation)
        self.cancel_btn.hide()
        acts.addWidget(self.cancel_btn)
        acts.addWidget(QLabel("Start"))
        self.range_start = QLineEdit()
        self.range_start.setPlaceholderText("0x0")
        self.range_start.setToolTip("Start address, hex like 0x1000 or decimal. Empty is 0.")
        self.range_start.setMaximumWidth(90)
        acts.addWidget(self.range_start)
        acts.addWidget(QLabel("Size"))
        self.range_size = QLineEdit()
        self.range_size.setPlaceholderText("to end")
        self.range_size.setToolTip(
            "Size for Read and Blank check; empty is to the end of the chip. "
            "Verify and Write use the length of the buffer."
        )
        self.range_size.setMaximumWidth(90)
        acts.addWidget(self.range_size)
        acts.addStretch()
        self.force = QCheckBox("Force")
        self.force.setToolTip("Go on even if the chip ID, VPP or VCC check fails")
        acts.addWidget(self.force)
        rl.addLayout(acts)
        self.write_opts_label = QLabel()
        self.write_opts_label.setObjectName("warn")
        self.write_opts_label.hide()
        rl.addWidget(self.write_opts_label)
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
        self.log.collapsed_changed.connect(self._log_collapsed)
        self.log.debug_changed.connect(self._set_debug_log)
        self.log.filter.currentIndexChanged.connect(
            lambda i: self.settings.setValue("log/filter", i)
        )
        self._log_bridge = LogBridge(self)
        self._log_bridge.line.connect(self.log.add_line)

        self.vsplit = vsplit = QSplitter(Qt.Vertical)
        vsplit.setChildrenCollapsible(False)
        vsplit.setHandleWidth(9)
        vsplit.addWidget(hexbox)
        vsplit.addWidget(self.log)
        vsplit.setSizes([520, 200])
        vsplit.splitterMoved.connect(self._save_log_sizes)
        rl.addWidget(vsplit, 1)

        self.setCentralWidget(right)
        self.pos_label = QLabel("")
        self.statusBar().addPermanentWidget(self.pos_label)
        self.statusBar().showMessage("Ready")

    def _load_chips(self) -> None:
        from firestarter.database import EpromDatabase

        self.db = EpromDatabase()
        self.chips = chips = load_chips(self.db)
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
        if self._write_options != write_options.DEFAULT and getattr(
            self._chip, "cli_name", None
        ) != getattr(chip, "cli_name", None):
            self.log.add("Write options reset to the defaults for the new chip", "info")
            self._set_write_options(write_options.DEFAULT)
        self._chip = chip
        self._rail_target = self._find_rail_target(chip)
        self._operations = self._find_operations(chip)
        self.card.show_chip(chip)
        self._show_jumpers()
        if chip is not None:
            self.settings.setValue("chip", chip.cli_name)
        self._set_enabled()

    def edit_write_options(self) -> None:
        chip = self.current_chip()
        if chip is None:
            return
        dlg = WriteOptionsDialog(chip, self._write_options, self, can_erase=self._can_erase())
        if dlg.exec() == QDialog.Accepted:
            self._set_write_options(dlg.options())
        dlg.deleteLater()

    def _set_write_options(self, options: write_options.WriteOptions) -> None:
        self._write_options = options
        words = write_options.summary(options)
        self.write_opts_label.setText("Write options: " + ", ".join(words))
        self.write_opts_label.setVisible(bool(words))

    def show_pin_layout(self) -> None:
        chip = self.current_chip()
        if chip is None:
            return
        if pin_layout.show_pin_layout(chip, self) is None:
            dialogs.warn(self, "Pin layout", f"No pin layout for {chip.part}.")

    def _set_enabled(self) -> None:
        busy = self.busy()
        probing = self.probing()  # the probe holds the ports
        chip = self.current_chip()
        have_chip = chip is not None
        p = self.current_programmer()
        loader = p is not None and p.is_loader  # no firmware runs: firmware install only
        support = self._operation_support()
        for key, b in self.btns.items():
            if key == "ram_test":
                need = chip is not None and chip.is_ram
            elif key in support:
                need = support[key].supported
            else:
                need = key == "read" or bool(self.hex.data())
            b.setEnabled(have_chip and not loader and not busy and not probing and need)
        for key in ("erase", "blank", "id"):
            self.btns[key].setToolTip(support[key].reason if key in support else "")
        self.refresh_btn.setEnabled(not busy and not probing)
        self.info_btn.setEnabled(have_chip)
        self.force.setEnabled(not busy)
        self.write_opts_btn.setEnabled(have_chip and not busy)
        self.info_act.setEnabled(have_chip)
        self.range_start.setEnabled(not busy)
        self.range_size.setEnabled(not busy)
        board = self._board_ready()
        self.board_btn.setEnabled(board)
        self.board_act.setEnabled(board)
        no_vpp = have_chip and self._rail_target is None
        self.voltage_btn.setEnabled(board and not no_vpp)
        self.voltage_btn.setToolTip(
            "The selected chip needs no programming voltage"
            if no_vpp
            else "Read the VPP or VPE rail while you turn the potentiometer"
        )
        if self.voltage_dialog is not None:
            self.voltage_dialog.set_ready(board, self._voltage_not_ready())
        firmware = p is not None and not busy and not probing
        self.fw_btn.setEnabled(firmware)
        self.fw_act.setEnabled(firmware)
        self.cancel_btn.setVisible(busy)
        self.cancel_btn.setEnabled(
            self._cancellable and self.worker is not None and not self.worker.is_cancelling()
        )
        have_data = bool(self.hex.data())
        self.hex.set_read_only(busy)  # no edits while an operation uses the buffer
        self.save_act.setEnabled(have_data)
        self.save_as_act.setEnabled(have_data)
        self.paste_act.setEnabled(have_data and not busy)
        self.fill_act.setEnabled(have_data and not busy)
        self._undo_enabled()
        chip = self.current_chip()
        size = len(self.hex.data())
        self.fit_act.setEnabled(not busy and chip is not None and 0 < size != chip.size)
        self.split_act.setEnabled(not busy and size > 0)
        for b in self.diff_btns:
            b.setEnabled(self.compare.has_reference())

    def _undo_enabled(self) -> None:
        busy = self.busy()
        self.undo_act.setEnabled(self.hex.undo_stack.canUndo() and not busy)
        self.redo_act.setEnabled(self.hex.undo_stack.canRedo() and not busy)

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
        if self.probing() or self.busy():
            return
        current = self.current_programmer()
        keep = current.port if current else self.settings.value("port")
        self.releases = None  # read them again after the probe
        self.programmers = programmers.discover()
        self._fill_ports(keep)
        if not self.programmers:
            self.log.add("No programmer found", "warn")
            self._set_enabled()
            return
        self._probe(self.programmers)

    def _probe(self, boards: list[programmers.Programmer]) -> None:
        self.log.add(f"Probing {len(boards)} board(s)…", "info")
        thread = programmers.ProbeThread(boards, self)
        thread.probed.connect(self._probed)
        thread.finished.connect(self._probe_done)
        self.probe_thread = thread
        self._set_enabled()
        thread.start()

    def _fill_ports(self, keep: str | None) -> None:
        self.port.blockSignals(True)
        self.port.clear()
        for p in self.programmers:
            self.port.addItem(self._port_text(p), p.port)  # the port shows in the panel only
        self.port.addItem("Other port…", OTHER_PORT)
        self.port.setItemData(
            self.port.count() - 1, "Type the name of a serial port to use", Qt.ToolTipRole
        )
        i = self.port.findData(keep)
        self.port.setCurrentIndex(max(i, 0) if self.programmers else -1)
        self._port_index = self.port.currentIndex()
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
        where = programmers.where(done)
        if done.status == programmers.READY:
            self.log.add(
                f"{where}: {done.name}, firmware {done.fw_version} ({done.fw_board}), "
                f"{done.hw_revision or 'hardware revision unknown'}",
                "ok",
            )
        else:
            reason = f": {done.detail}" if done.detail else ""
            self.log.add(
                f"{where}: {done.usb_name}, {programmers.STATUS_TEXT[done.status]}{reason}",
                "info" if done.is_loader else "warn",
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
        if self._closing:
            self.close()
        elif self.releases is None:
            self._check_releases()

    def current_programmer(self) -> programmers.Programmer | None:
        port = self.port.currentData()
        return next((p for p in self.programmers if p.port == port), None)

    def _programmer_picked(self) -> None:
        port = self.port.currentData()
        if port == OTHER_PORT:
            self._other_port()
        elif port:
            self._port_index = self.port.currentIndex()
            if port != programmers.LOADER_PORT:  # the loader is gone after the install
                self.settings.setValue("port", port)

    def _other_port(self) -> None:
        """Ask for a port that the USB scan did not list, add it, and probe it."""
        text, ok = dialogs.get_text(
            self, "Other port", "Serial port (for example /dev/ttyUSB1 or COM5):"
        )
        port = text.strip()
        if not ok or not port or self.probing() or self.busy():
            self.port.setCurrentIndex(self._port_index)
            return
        if not any(p.port == port for p in self.programmers):
            self.programmers = programmers.number_duplicates(
                [*self.programmers, programmers.Programmer(port, programmers.OTHER_PORT_NAME)]
            )
            self._fill_ports(port)
            self._probe([p for p in self.programmers if p.port == port])
        else:
            self.port.setCurrentIndex(self.port.findData(port))
            self._port_index = self.port.currentIndex()
        self.settings.setValue("port", port)

    def _show_programmer(self) -> None:
        p = self.current_programmer()
        self._show_jumpers()
        if p is None:
            self.prog_card.clear()
            return
        hw = p.hw_revision or NO_VALUE
        if p.hw_override and p.hw_detected:
            hw += f" ({p.hw_detected})"
        status = programmers.STATUS_TEXT[p.status]
        firmware = p.fw_version or NO_VALUE
        update = self._update_for(p)
        if update is not None:
            firmware += f" · {update['version']} available"
        self.prog_card.set_info(
            p.name,
            programmers.where(p),
            [
                ("Firmware", firmware),
                ("Board", p.fw_board or NO_VALUE),
                ("Hardware", hw),
                ("Status", status),
            ],
        )
        self.prog_card.setToolTip(p.detail)

    # ---- the log panel -------------------------------------------------
    def _restore_log(self) -> None:
        """Bring back the split sizes, the collapsed state and the filter of the last run."""
        sizes = [int(str(x)) for x in (self.settings.value("log/sizes") or [])]
        if len(sizes) == 2 and min(sizes) > 0:
            self.vsplit.setSizes(sizes)
        index = int(str(self.settings.value("log/filter", self.log.filter.currentIndex())))
        if 0 <= index < self.log.filter.count():
            self.log.filter.setCurrentIndex(index)
        if str(self.settings.value("log/collapsed", "false")).lower() == "true":
            self.log.set_collapsed(True)

    def _toggle_log(self) -> None:
        self.log.set_collapsed(not self.log.is_collapsed())

    def _log_collapsed(self, collapsed: bool) -> None:
        """Give the log only its title bar, or the size it had before."""
        self.log_act.setChecked(not collapsed)
        self.settings.setValue("log/collapsed", collapsed)
        total = sum(self.vsplit.sizes())
        if collapsed:
            self._log_sizes = self.vsplit.sizes()
            bar = self.log.bar_height()
            self.log.setMaximumHeight(bar)
            self.vsplit.setSizes([max(total - bar, 1), bar])
        else:
            self.log.setMaximumHeight(16777215)  # QWIDGETSIZE_MAX
            sizes = self._log_sizes or [int(total * 0.72), total - int(total * 0.72)]
            self.vsplit.setSizes(sizes)

    def _save_log_sizes(self) -> None:
        if not self.log.is_collapsed():
            self.settings.setValue("log/sizes", self.vsplit.sizes())

    def _set_debug_log(self, on: bool) -> None:
        """Debug mode: show the package log, and run the next operations verbose."""
        if on and self._detach_log is None:
            from firestarter import api

            self._detach_log = api.capture_log(self._log_bridge.line.emit)
            self.log.add("Debug log on: the package log is shown; operations run verbose", "info")
        elif not on and self._detach_log is not None:
            self._detach_log()
            self._detach_log = None
            self.log.add("Debug log off", "info")

    def _show_jumpers(self) -> None:
        """Draw the jumpers of the programmer's revision, set for the chip (empty pins without one)."""
        from firestarter import api

        p = self.current_programmer()
        chip = self.current_chip()
        try:
            settings = api.jumper_settings(
                p.hw_revision if p else None, chip.cli_name if chip else None, db=self.db
            )
        except api.ChipNotFoundError:
            settings = api.jumper_settings(p.hw_revision if p else None, db=self.db)
        self.jumpers.set_settings(settings)

    # ---- running operations ------------------------------------------
    def busy(self) -> bool:
        return self.worker is not None

    def run(
        self,
        name: str,
        op: worker.Operation,
        build: Builder,
        *,
        with_chip: bool = True,
        on_done: Callable[[bool], None] | None = None,
        cancellable: bool = True,
    ) -> bool:
        """Run ``op(session, on_progress, on_notice, cancel)`` on the chosen programmer.

        ``build(run, value)`` turns the value the operation returns into the ``Result`` that
        is shown (None shows none). ``on_done(ok)`` is called when the operation has ended.
        Returns False when another operation or the probe holds the port. Without
        ``cancellable`` the Cancel button is off: the operation must not be stopped.
        """
        if self.busy() or self.probing():
            return False
        current = self.current_programmer()
        port = programmers.session_port(current)
        if port:
            self.settings.setValue("port", port)
        self.progress.setValue(0)
        self._build = build
        self._on_done = on_done
        self._op_ok = False
        self._cancellable = cancellable
        self._run = results.Run(
            name,
            self.current_chip() if with_chip else None,
            f"{current.name} ({programmers.where(current)})"
            if current
            else "the first programmer found",
        )
        self._notices = []
        w = worker.OperationWorker(name, op, port, self.db, self, verbose=self.log.debug)
        w.progress.connect(self.progress.setValue)
        w.notice.connect(self._op_notice)
        w.succeeded.connect(self._op_succeeded)
        w.failed.connect(self._op_failed)
        w.cancelled.connect(self._op_cancelled)
        w.finished.connect(self._op_finished)
        self.worker = w
        self.log.add(f"{name}: {self._run.started}…", "info")
        self.statusBar().showMessage("Working…")
        self._set_enabled()
        self._started = time.monotonic()
        w.start()
        return True

    def cancel_operation(self) -> None:
        if self.worker is not None and not self.worker.is_cancelling():
            self.worker.cancel()
            self.log.add("Cancelling…", "warn")
            self._set_enabled()

    def _op_notice(self, level: str, text: str) -> None:
        self._notices.append((level, text))
        self.log.add(text, level)

    def _finished_run(self) -> results.Run:
        assert self._run is not None
        return replace(
            self._run,
            seconds=time.monotonic() - self._started,
            notices=tuple(self._notices),
        )

    def _op_succeeded(self, value: Any) -> None:
        self.progress.setValue(100)
        build, self._build = self._build, None
        self._op_ok = True
        if build is not None:
            result = build(self._finished_run(), value)
            if result is not None:
                self.show_result(result)

    def _op_failed(self, exc: BaseException) -> None:
        self.progress.setValue(0)
        self.show_result(results.error_result(self._finished_run(), exc))

    def _op_cancelled(self) -> None:
        self.progress.setValue(0)
        self.show_result(results.cancelled_result(self._finished_run()))

    def _op_finished(self) -> None:
        w, self.worker = self.worker, None
        self._build = None
        if w is not None:
            w.deleteLater()
        self._set_enabled()
        done, self._on_done = self._on_done, None
        if done is not None:
            done(self._op_ok)
        if self._closing:
            self.close()

    # ---- results -------------------------------------------------------
    def log_result(self, result: results.Result) -> None:
        """Log the result and show its headline in the status bar."""
        self.log.add(f"{result.title}: {result.summary()}", result.level)
        for line in result.details:
            if line:
                self.log.add(line, result.level)
        self.statusBar().showMessage(f"{result.title}: {result.headline}")

    def show_result(self, result: results.Result) -> None:
        """Log the result, show it in the status bar, and open the result dialog."""
        self.log_result(result)
        if self.result_dialog is not None:
            self.result_dialog.close()
            self.result_dialog.deleteLater()
        self.result_dialog = ResultDialog(
            result,
            self.board_dialog
            or self.firmware_dialog
            or self.voltage_dialog
            or self,  # over an open tool dialog
            on_goto=self.show_range,
            on_select=self.set_chip,
        )
        if not self._closing:
            self.result_dialog.open()

    def show_about(self) -> None:
        d = AboutDialog(self)
        d.finished.connect(d.deleteLater)
        d.open()

    def show_range(self, start: int, end: int) -> None:
        """Select the bytes ``start``..``end`` in the hex view, as far as the buffer goes."""
        size = len(self.hex.data())
        if start < size:
            self.hex.select_range(start, min(end, size - 1))

    # ---- firmware --------------------------------------------------------
    def _update_for(self, p: programmers.Programmer) -> Any:
        """The release that updates the firmware of ``p``: a beta only on a beta UI."""
        return firmware_check.update_for(p, self.releases, firmware_check.betas_allowed())

    def _check_releases(self) -> None:
        """Read the firmware releases once (no port is opened); the panel marks updates."""
        if self.release_check is not None:
            return
        check = firmware_check.ReleaseCheck(self)
        check.checked.connect(self._releases_read)
        check.failed.connect(self._releases_failed)
        check.finished.connect(self._release_check_done)
        self.release_check = check
        check.start()

    def _releases_read(self, releases: list[Any]) -> None:
        self.releases = releases
        self.log.add(f"Firmware releases: {len(releases)} found", "debug")
        for p in self.programmers:
            update = self._update_for(p) if p.is_programmer else None
            if update is not None:
                self.log.add(
                    f"{p.name}: firmware {update['version']} is available "
                    f"(installed {p.fw_version})",
                    "info",
                )
        self._show_programmer()
        if self.firmware_dialog is not None:
            self.firmware_dialog.set_releases(releases)

    def _releases_failed(self, text: str) -> None:
        self.log.add(f"Firmware releases not read: {text}", "debug")
        if self.firmware_dialog is not None:
            self.firmware_dialog.set_releases_failed(text)

    def _release_check_done(self) -> None:
        check, self.release_check = self.release_check, None
        if check is not None:
            check.deleteLater()
        if self._closing:
            self.close()

    def open_firmware(self) -> None:
        p = self.current_programmer()
        if p is None or self.busy() or self.probing():
            return
        d = FirmwareDialog(p, self)
        d.install_requested.connect(self._fw_install)
        d.finished.connect(self._firmware_closed)
        self.firmware_dialog = d
        if self.releases is not None:
            d.set_releases(self.releases)
        else:
            self._check_releases()
        d.open()

    def _firmware_closed(self) -> None:
        d, self.firmware_dialog = self.firmware_dialog, None
        if d is not None:
            d.deleteLater()

    def install_question(self, p: programmers.Programmer, version: str) -> str:
        """The confirmation text before firmware ``version`` is installed on ``p``."""
        from firestarter import api

        text = (
            f"Install firmware {version} on {p.name}?\n\nDo not unplug the board while it installs."
        )
        if api.install_needs_empty_socket(install_board(p), p.usb_kind):
            text += (
                "\n\nRemove the chip from the ZIF socket first: the serial lines of this "
                "board are also data bus lines."
            )
        return text

    def _fw_install(self, version: str, force: bool) -> None:
        d = self.firmware_dialog
        if d is None or self.busy() or self.probing():
            return
        p = d.programmer
        if firmware_check.is_beta(version) and not firmware_check.betas_allowed():
            text = f"Firmware {version} is a beta. This UI installs stable firmware only."
            self.log.add(text, "warn")
            dialogs.warn(d, "Firmware", text)
            return
        if not dialogs.confirm(
            d, "Install firmware", self.install_question(p, version), danger=True
        ):
            return
        loader = p.is_loader
        port = programmers.session_port(p)
        # The API asks its questions ("Download avrdude?") from the worker thread.
        asker = worker.Asker(
            lambda q: dialogs.confirm(self.firmware_dialog or self, "Firmware", q), self
        )

        def pick(_question: str, targets: list[Any], default: int | None) -> Any:
            for t in targets:
                if t.is_loader if loader else t.port == port:
                    return t
            return None

        def op(session: Any, *_: Any) -> Any:
            return session.update_firmware(
                install=True,
                version=version,
                force=force,
                board=install_board(p) if loader else None,
                confirm=asker,
                choose=pick,
            )

        installed = False

        def build(run: results.Run, update: Any) -> results.Result:
            nonlocal installed
            result = results.firmware_result(run, update)
            installed = update.outcome == "installed"
            if result.level == results.OK and self.firmware_dialog is not None:
                self.firmware_dialog.set_busy(False)
                self.firmware_dialog.accept()  # the result dialog takes its place
            return result

        def done(_ok: bool) -> None:
            asker.deleteLater()
            if self.firmware_dialog is not None:
                self.firmware_dialog.set_busy(False)
            if installed:  # the board restarts with it (a loader board as a serial port)
                QTimer.singleShot(RESTART_MS, self._refresh_ports)

        if self.run("Firmware", op, build, with_chip=False, on_done=done, cancellable=False):
            d.set_busy(True)

    # ---- board settings ------------------------------------------------
    def _board_ready(self) -> bool:
        """A programmer with Firestarter firmware is chosen, and nothing holds its port."""
        p = self.current_programmer()
        return p is not None and p.is_programmer and not self.busy() and not self.probing()

    def open_board_settings(self) -> None:
        p = self.current_programmer()
        if p is None or not self._board_ready():
            return
        detected = p.hw_detected if p.hw_override else p.hw_revision
        d = BoardSettingsDialog(p.name, detected, self)
        d.apply_requested.connect(self._board_apply)
        d.calibrate_requested.connect(self._board_calibrate)
        d.reset_requested.connect(self._board_reset)
        d.finished.connect(self._board_closed)
        self.board_dialog = d
        d.open()
        self._board_run(lambda s, *_: s.hardware_config(), self._board_loaded, "Reading…")

    def _board_closed(self) -> None:
        d, self.board_dialog = self.board_dialog, None
        if d is not None:
            d.deleteLater()

    def _board_run(
        self,
        op: worker.Operation,
        build: Builder,
        text: str,
        after: Callable[[], None] | None = None,
    ) -> None:
        """Run one board access for the dialog; ``after`` runs when it succeeded."""

        def done(ok: bool) -> None:
            if self.board_dialog is not None:
                self.board_dialog.set_busy(False, "" if ok else "The last access failed.")
            if ok and after is not None:
                after()

        if self.run("Board settings", op, build, with_chip=False, on_done=done):
            if self.board_dialog is not None:
                self.board_dialog.set_busy(True, text)

    def _board_loaded(self, run: results.Run, config: Any) -> None:
        if self.board_dialog is not None:
            self.board_dialog.load(config)
        cal = config.calibration
        self.log.add(
            f"Board settings: override {results.override_text(config)}, "
            f"R1 {results.ohm(cal.r1)}, R2 {results.ohm(cal.r2)}, "
            f"reference {results.reference_text(cal)}",
            "info",
        )

    def _problems_only(self, result: results.Result) -> results.Result | None:
        """A board settings result opens a dialog only when it is not OK; else it is logged."""
        if result.level == results.OK:
            self.log_result(result)
            return None
        return result

    def _board_apply(self, changed: dict[str, int], close: bool) -> None:
        before = self.board_dialog.config if self.board_dialog else None
        if before is None:
            return
        stored = False

        def op(session: Any, *_: Any) -> Any:
            session.set_hardware_config(**changed)
            return session.hardware_config()

        def build(run: results.Run, after: Any) -> results.Result | None:
            nonlocal stored
            if self.board_dialog is not None:
                self.board_dialog.load(after)
            result = results.board_settings_result(run, before, after, changed)
            stored = result.level == results.OK
            return self._problems_only(result)

        def after() -> None:
            if "revision" in changed:  # the revision in use changed: the panel and the jumpers
                self._reprobe()
            if close and stored and self.board_dialog is not None:
                self.board_dialog.accept()

        self._board_run(op, build, "Writing…", after)

    def _board_calibrate(self, volts: float) -> None:
        def op(session: Any, *_: Any) -> Any:
            return session.calibrate(volts), session.hardware_config()

        self._board_run(op, self._board_calibrated, "Calibrating…")

    def _board_reset(self) -> None:
        from firestarter.api import BANDGAP_NOMINAL_MV

        if not dialogs.confirm(
            self.board_dialog or self,
            "Reset the voltage reference",
            f"Restore the nominal {BANDGAP_NOMINAL_MV} mV reference? "
            "The calibration of this board is lost.",
        ):
            return

        def op(session: Any, _progress: Any, on_notice: Any, _cancel: Any) -> Any:
            return session.reset_calibration(on_notice=on_notice), session.hardware_config()

        self._board_run(op, self._board_calibrated, "Resetting…")

    def _board_calibrated(self, run: results.Run, value: Any) -> results.Result | None:
        change, config = value
        if self.board_dialog is not None:
            self.board_dialog.load(config)
        return self._problems_only(results.calibration_result(run, change))

    # ---- adjust voltage ------------------------------------------------
    def _find_rail_target(self, chip: Chip | None) -> Any:
        """``api.rail_target`` of ``chip``: None without a chip or when it needs no VPP."""
        if chip is None:
            return None
        from firestarter import api

        try:
            return api.rail_target(chip.cli_name, db=self.db)
        except api.ChipNotFoundError:
            return None

    def _find_operations(self, chip: Chip | None) -> Any:
        """``api.chip_operations`` of ``chip``: None without a chip."""
        if chip is None:
            return None
        from firestarter import api

        try:
            return api.chip_operations(chip.cli_name, db=self.db)
        except api.ChipNotFoundError:
            return None

    def _can_erase(self) -> bool:
        """True when ``api.chip_operations`` says the selected chip can be erased."""
        ops = self._operations
        return bool(ops is not None and ops.erase.supported)

    def _operation_support(self) -> dict[str, Any]:
        """The ``OperationSupport`` of the Erase, Blank check and Chip ID buttons."""
        ops = self._operations
        if ops is None:
            return {}
        return {"erase": ops.erase, "blank": ops.blank_check, "id": ops.chip_id}

    def _voltage_not_ready(self) -> str:
        """Why a reading cannot start now ("" when it can)."""
        p = self.current_programmer()
        if p is None or not p.is_programmer:
            return "No programmer with Firestarter firmware."
        if self.busy() or self.probing():
            return "The programmer is busy."
        return ""

    def open_voltage(self) -> None:
        if self.voltage_dialog is not None:
            self.voltage_dialog.raise_()
            return
        chip = self.current_chip()
        d = VoltageDialog(chip.part if chip else None, self._rail_target, self)
        d.start_requested.connect(self._voltage_start)
        d.stop_requested.connect(self._voltage_stop)
        d.rail_changed.connect(self._voltage_rail)
        d.finished.connect(self._voltage_closed)
        self.voltage_dialog = d
        self._set_enabled()
        d.open()

    def _voltage_start(self, rail: str) -> None:
        bridge = self._voltage_bridge

        def op(session: Any, _progress: Any, _notice: Any, cancel: Any) -> Any:
            return session.read_voltage(rail, bridge.sample.emit, cancel=cancel)

        def build(run: results.Run, _value: Any) -> results.Result | None:
            return self._problems_only(results.voltage_result(run, rail, self._voltage_last))

        self._voltage_last = None
        if self.run("Adjust voltage", op, build, with_chip=False, on_done=self._voltage_done):
            self._voltage_reading = rail
            if self.voltage_dialog is not None:
                self.voltage_dialog.set_reading(True)

    def _voltage_stop(self) -> None:
        if self._voltage_reading is not None and self.worker is not None:
            self.worker.cancel()  # read_voltage turns the rail off and returns
            self._set_enabled()

    def _voltage_rail(self, rail: str) -> None:
        """Another rail was chosen: a running reading stops and starts on the new rail."""
        if self._voltage_reading is not None and self._voltage_reading != rail:
            self._voltage_next = rail
            self._voltage_stop()

    def _voltage_sample(self, sample: Any) -> None:
        self._voltage_last = sample
        if self.voltage_dialog is not None:
            self.voltage_dialog.show_sample(sample)

    def _voltage_done(self, _ok: bool) -> None:
        self._voltage_reading = None
        if self.voltage_dialog is not None:
            self.voltage_dialog.set_reading(False)
        rail, self._voltage_next = self._voltage_next, None
        if rail is not None and self.voltage_dialog is not None:
            self._voltage_start(rail)

    def _voltage_closed(self) -> None:
        self._voltage_next = None
        self._voltage_stop()
        d, self.voltage_dialog = self.voltage_dialog, None
        if d is not None:
            d.deleteLater()

    def _reprobe(self) -> None:
        p = self.current_programmer()
        if p is not None and not self.probing():
            self._probe([p])

    def _chip_and_force(self) -> tuple[Chip, bool]:
        chip = self.current_chip()
        assert chip is not None  # the buttons are disabled without a chip
        return chip, self.force.isChecked()

    def _range(self, chip: Chip, length: int | None = None) -> tuple[int | None, int | None] | None:
        """The Start and Size fields as (address, size); None for an empty field.

        ``length`` is the buffer length for Write and Verify, which ignore Size. None when a
        field is not a number or the range runs past the end of the chip: the status bar says
        so and nothing runs. The package does not refuse every such range itself.
        """
        try:
            address = int(self.range_start.text().strip() or "0", 0)
            size_text = self.range_size.text().strip()
            size = int(size_text, 0) if size_text else None
        except ValueError:
            self.statusBar().showMessage("Not a valid address")
            return None
        end = chip.size
        if end <= 0:  # the database gives no size: nothing to check against
            return address or None, size
        if address >= end:
            self.statusBar().showMessage(
                f"Start 0x{address:X} is past the end of {chip.part} (0x{end - 1:X})"
            )
            return None
        span = length if length is not None else size
        if span is not None and address + span > end:
            what = "The buffer" if length is not None else "Start + Size"
            self.statusBar().showMessage(
                f"{what} runs past the end of {chip.part}: 0x{address:X} + 0x{span:X} > 0x{end:X}"
            )
            return None
        return address or None, size

    def _size_ignored(self, name: str) -> None:
        """Say in the status bar that Write and Verify take the size from the buffer."""
        if self.range_size.text().strip():
            self.statusBar().showMessage(f"Working… {name} ignores Size: the buffer sets the size")

    def _range_result(
        self, result: results.Result, start: int, length: int, *, shown: bool
    ) -> results.Result:
        """The result for a range: the first difference becomes an offset in the buffer.

        ``shown`` adds the range as a fact, so only a range other than the whole chip shows it.
        """
        if result.first_range is not None:
            first, last = result.first_range
            result = replace(result, first_range=(first - start, last - start))
        if shown:
            result = results.with_range(result, start, start + length - 1)
        return result

    def do_read(self) -> None:
        chip, force = self._chip_and_force()
        rng = self._range(chip)
        if rng is None:
            return
        address, size = rng
        start = address or 0
        shown = bool(start) or size is not None

        def op(s, progress, notice, cancel):
            return s.read(
                chip.cli_name,
                address=address,
                size=size,
                force=force,
                on_progress=progress,
                cancel=cancel,
            )

        def done(run: results.Run, data: bytes) -> results.Result:
            label = f"{chip.part} (read)"
            if shown and data:
                label = f"{chip.part} (read @ 0x{start:X}–0x{start + len(data) - 1:X})"
            self._set_buffer(data, label, chip.part)
            return self._range_result(results.read_result(run, data), start, len(data), shown=shown)

        self.run("Read", op, done)

    def do_write(self) -> None:
        chip, force = self._chip_and_force()
        data = bytes(self.hex.data())
        rng = self._range(chip, len(data))
        if rng is None:
            return
        address, _ = rng  # the file length gives the size
        start = address or 0
        options = write_options.for_chip(self._write_options, chip, can_erase=self._can_erase())
        words = write_options.summary(options)
        text = f"Write {len(data):,} bytes to {chip.part}?\nThe chip contents will be overwritten."
        if start:
            text = (
                f"Write {len(data):,} bytes to {chip.part} from 0x{start:06X}?\n"
                "The erase before the write may clear the rest of the chip.\n"
                "The chip contents will be overwritten."
            )
        if words:
            text += "\n\nWrite options: " + ", ".join(words)
        if not dialogs.confirm(self, "Write chip", text, danger=bool(start)):
            return
        kwargs = write_options.write_kwargs(options)

        def op(s, progress, notice, cancel):
            return s.write(
                chip.cli_name,
                data,
                address=address,
                **kwargs,
                force=force,
                on_progress=progress,
                on_notice=notice,
                cancel=cancel,
            )

        if self.run(
            "Write",
            op,
            lambda run, value: self._range_result(
                results.write_result(run, len(data), value),
                start,
                len(data),
                shown=bool(start),
            ),
        ):
            self._size_ignored("Write")

    def do_verify(self) -> None:
        chip, force = self._chip_and_force()
        data = bytes(self.hex.data())
        rng = self._range(chip, len(data))
        if rng is None:
            return
        address, _ = rng  # the buffer gives the size
        start = address or 0

        def op(s, progress, notice, cancel):
            return s.verify(
                chip.cli_name,
                data,
                address=address,
                full=True,
                force=force,
                on_progress=progress,
                cancel=cancel,
            )

        if self.run(
            "Verify",
            op,
            lambda run, outcome: self._range_result(
                results.verify_result(run, outcome), start, len(data), shown=bool(start)
            ),
        ):
            self._size_ignored("Verify")

    def do_blank(self) -> None:
        chip, force = self._chip_and_force()
        rng = self._range(chip)
        if rng is None:
            return
        address, size = rng
        start = address or 0

        def op(s, progress, notice, cancel):
            return s.blank_check(
                chip.cli_name,
                address=address,
                size=size,
                full=True,
                force=force,
                on_progress=progress,
                cancel=cancel,
            )

        def done(run: results.Run, outcome: Any) -> results.Result:
            length = size if size is not None else chip.size - start
            return self._range_result(
                results.blank_result(run, outcome),
                start,
                length,
                shown=bool(start) or size is not None,
            )

        self.run("Blank check", op, done)

    def do_id(self) -> None:
        chip, force = self._chip_and_force()

        def op(s, progress, notice, cancel):
            return s.chip_id(chip.cli_name, force=force)

        self.run("Chip ID", op, lambda run, value: results.chip_id_result(run, value, self.chips))

    def do_erase(self) -> None:
        chip, force = self._chip_and_force()
        opts = erase_options.ask_erase_options(self, chip)
        if opts is None:
            return

        def op(s, progress, notice, cancel):
            return s.erase(
                chip.cli_name,
                sector=opts.sector,
                blank_check=opts.blank_check,
                force=force,
                on_progress=progress,
                cancel=cancel,
            )

        self.run("Erase", op, lambda run, value: results.erase_result(run, value, opts.sector))

    def do_ram_test(self) -> None:
        chip, force = self._chip_and_force()
        if chip.non_volatile and not dialogs.confirm(
            self,
            "RAM test",
            f"Run the RAM test on {chip.part}?\nThe test overwrites every cell: "
            "the data stored on this non-volatile part is lost.",
            danger=True,
        ):
            return

        def op(s, progress, notice, cancel):
            return s.ram_test(
                chip.cli_name, force=force, on_progress=progress, on_notice=notice, cancel=cancel
            )

        self.run("RAM test", op, results.ram_test_result)

    # ---- binary handling ---------------------------------------------
    def _set_buffer(
        self, data: bytes, label: str, stem: str | None = None, path: str | None = None
    ) -> None:
        self._label = label
        if stem is not None:
            self._stem = stem
        self.hex.set_data(data)
        self._path = path
        self.compare.buffer_changed(label)
        self._show_sums()
        self._set_enabled()

    def _show_sums(self) -> None:
        data = self.hex.data()
        sums = " · ".join(f"{name} {value}" for name, value in results.checksums(data))
        self.file_label.setText(f"{self._label} · {len(data):,} bytes · {sums}")

    def _edited(self) -> None:
        self._show_sums()

    def _clean_changed(self, clean: bool) -> None:
        self.setWindowModified(not clean)

    def paste_bytes(self) -> None:
        """Write the clipboard text into the buffer at the selection."""
        try:
            self.hex.paste(QGuiApplication.clipboard().text())
        except ValueError:
            ascii_ = self.hex.column() == "ascii"
            self.statusBar().showMessage("Not ASCII text" if ascii_ else "Not valid hex")

    def fill_selection(self) -> None:
        """Write a value over the selected bytes."""
        if not self.hex.editable():
            return
        lo, hi = self.hex.selection()
        text, ok = dialogs.get_text(
            self,
            "Fill selection",
            f"Fill {hi - lo + 1:,} bytes with (hex bytes, e.g. FF or DE AD):",
            "FF",
        )
        if not ok or not text.strip():
            return
        try:
            pattern = parse_hex(text)
        except ValueError:
            self.statusBar().showMessage("Not valid hex")
            return
        self.hex.fill(pattern)

    def open_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Open", str(self.settings.value("dir", "")), image_files.OPEN_FILTER
        )
        if path:
            self.load_path(path)

    def load_path(self, path: str) -> bool:
        """Open a binary, Intel HEX or S-record file into the buffer. False when it fails."""
        name = os.path.basename(path)
        try:
            image = image_files.load(path)
        except (OSError, image_files.ImageFormatError) as exc:
            self.show_result(results.file_error_result("Open", name, exc))
            return False
        stem = os.path.splitext(name)[0]
        self.settings.setValue("dir", os.path.dirname(path))
        self._add_recent(path)
        self.log.add(f"Opened {path}", "info")
        chip = self.current_chip()
        if chip is not None and image.data and len(image.data) != chip.size:
            fitted = self._ask_fit(image.data, name, chip)
            if fitted is not None:
                self._set_buffer(fitted, f"{name} (fitted)", stem)
                return True
        label = name
        if image.fmt != image_files.BINARY:
            label = f"{name} · {image_files.describe(image.fmt)}"
            if image.end > image.start:
                label += f" · 0x{image.start:06X}–0x{image.end - 1:06X}"
        self._set_buffer(image.data, label, stem, path)
        res = results.open_file_result(name, image, chip)
        if res.level == results.OK:
            self.log_result(res)
        else:
            self.show_result(res)
        return True

    def _ask_fit(self, data: bytes, name: str, chip: Chip) -> bytes | None:
        """Ask how to fit ``data`` to ``chip``. Returns the fitted bytes, or None to keep it."""
        dlg = FitDialog(data, name, chip.part, chip.size, self)
        try:
            if dlg.exec() != FitDialog.Accepted:
                return None
            values = dlg.values()
            if values is None:
                return None
            offset, fill = values
            fitted = dlg.result_data()
        finally:
            dlg.deleteLater()
        self.log.add(
            f"Fitted {name} ({len(data):,} bytes) to {chip.part} ({chip.size:,} bytes) "
            f"at offset {offset:#x}, fill {fill:02X}",
            "info",
        )
        return fitted

    def _fit_buffer(self) -> None:
        chip = self.current_chip()
        data = bytes(self.hex.data())
        if chip is None or not data:
            return
        label = self._label.removesuffix(" (fitted)")
        fitted = self._ask_fit(data, label, chip)
        if fitted is not None:
            self._set_buffer(fitted, f"{label} (fitted)")

    def _split_buffer(self) -> None:
        data = bytes(self.hex.data())
        if not data:
            return
        chip = self.current_chip()
        folder = str(self.settings.value("dir", "")) or os.getcwd()
        dlg = SplitDialog(data, self._stem, chip.size if chip else None, folder, self)
        try:
            if dlg.exec() != SplitDialog.Accepted:
                return
            files = dlg.files()
        finally:
            dlg.deleteLater()
        if not files:
            return
        existing = [os.path.basename(p) for p, _ in files if os.path.exists(p)]
        if existing and not dialogs.confirm(
            self,
            "Split binary",
            f"Replace {len(existing)} existing file(s)?\n" + "\n".join(existing),
            danger=True,
        ):
            return
        out_dir = os.path.dirname(files[0][0])
        try:
            os.makedirs(out_dir, exist_ok=True)
            for path, part in files:
                with open(path, "wb") as fh:
                    fh.write(part)
        except OSError as e:
            self.log.add(f"Split binary: {e}", "error")
            dialogs.warn(self, "Split binary", str(e))
            return
        self.settings.setValue("dir", out_dir)
        self.log.add(f"Saved {len(files)} parts to {out_dir}", "ok")

    def save_file(self) -> bool:
        """Write the buffer to its file, or ask for one. Return False when nothing is written."""
        if self._path is None:
            return self.save_file_as()
        return self._write(self._path)

    def save_file_as(self) -> bool:
        """Ask for a file and write the buffer to it. Return False when nothing is written."""
        filters = [f for f, _ in image_files.SAVE_FILTERS]
        start = self._path or str(self.settings.value("dir", "")) + "/dump.bin"
        path, selected = QFileDialog.getSaveFileName(self, "Save as", start, ";;".join(filters))
        if not path:
            return False
        if not os.path.splitext(os.path.basename(path))[1]:
            path += dict(image_files.SAVE_FILTERS).get(selected, ".bin")
        return self._write(path)

    def _write(self, path: str) -> bool:
        data = self.hex.data()
        name = os.path.basename(path)
        try:
            fmt = image_files.save(path, data)
        except (OSError, image_files.ImageFormatError) as exc:
            self.show_result(results.file_error_result("Save", name, exc))
            return False
        self.settings.setValue("dir", os.path.dirname(path))
        self._add_recent(path)
        self._path = path
        self._label = name
        self._stem = os.path.splitext(name)[0]
        self.compare.buffer_changed(self._label)
        self._show_sums()
        self.hex.undo_stack.setClean()
        self.log.add(f"Saved {len(data):,} bytes to {path} as {image_files.describe(fmt)}", "ok")
        return True

    def compare_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Compare with…", str(self.settings.value("dir", "")), image_files.OPEN_FILTER
        )
        if not path:
            return
        name = os.path.basename(path)
        try:
            ref = image_files.load(path).data
        except (OSError, image_files.ImageFormatError) as exc:
            self.show_result(results.file_error_result("Compare", name, exc))
            return
        self.compare.set_reference(ref, name)
        self.show_result(
            results.compare_file_result(
                name, len(self.hex.data()), len(ref), self.compare.diff_offsets()
            )
        )

    # ---- recent files ---------------------------------------------------
    def _recent_files(self) -> list[str]:
        value = self.settings.value("recent") or []
        if isinstance(value, str):  # the INI backend gives a one-item list as a str
            value = [value]
        return [str(p) for p in value]

    def _set_recent(self, paths: list[str]) -> None:
        self.settings.setValue("recent", paths[:MAX_RECENT])

    def _add_recent(self, path: str) -> None:
        path = os.path.abspath(path)
        key = os.path.normcase(path)
        rest = [p for p in self._recent_files() if os.path.normcase(os.path.abspath(p)) != key]
        self._set_recent([path, *rest])

    def _fill_recent_menu(self) -> None:
        self.recent_menu.clear()
        paths = self._recent_files()
        if not paths:
            self.recent_menu.addAction("No recent files").setEnabled(False)
            return
        for i, path in enumerate(paths, 1):
            a = self.recent_menu.addAction(
                f"&{i} {os.path.basename(path)} — {os.path.dirname(path)}"
            )
            a.setData(path)
            a.triggered.connect(self._open_recent)
        self.recent_menu.addSeparator()
        self.recent_menu.addAction("Clear list").triggered.connect(self._clear_recent)

    def _open_recent(self) -> None:
        action = self.sender()
        if isinstance(action, QAction):
            self.open_recent(str(action.data()))

    def open_recent(self, path: str) -> None:
        if not os.path.isfile(path):
            self._set_recent([p for p in self._recent_files() if p != path])
            self.statusBar().showMessage(f"The file is gone: {path}")
            self.log.add(f"The recent file is gone: {path}", "warn")
            return
        self.load_path(path)

    def _clear_recent(self) -> None:
        self._set_recent([])

    # ---- drag and drop --------------------------------------------------
    @staticmethod
    def _dropped_file(event: QDragEnterEvent | QDropEvent) -> str | None:
        """The local file that the drag carries, or None if it is not exactly one file."""
        urls = event.mimeData().urls()
        if len(urls) != 1 or not urls[0].isLocalFile():
            return None
        path = urls[0].toLocalFile()
        return path if os.path.isfile(path) else None

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        if self._dropped_file(event):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragMoveEvent(self, event) -> None:  # noqa: N802
        if self._dropped_file(event):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        path = self._dropped_file(event)
        if path is None:
            event.ignore()
            return
        event.acceptProposedAction()
        self.load_path(path)

    def goto_address(self) -> None:
        text, ok = dialogs.get_text(self, "Go to address", "Address (hex like 0x1F00, or decimal):")
        if ok and text.strip():
            try:
                self.hex.goto(int(text, 0))
            except ValueError:
                self.statusBar().showMessage("Not a valid address")

    def find_bytes(self) -> None:
        text, ok = dialogs.get_text(
            self, "Find", 'Hex bytes (e.g. DE AD BE EF) or text in quotes ("BASIC"):'
        )
        if not ok or not text.strip():
            return
        t = text.strip()
        try:
            needle = t[1:-1].encode() if t[0] == t[-1] == '"' and len(t) > 1 else parse_hex(t)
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
        """Close only when no thread runs: a running operation is cancelled first.

        The cancel takes effect at the next progress step, and the session then closes the
        link. The window closes when the thread finishes (``_op_finished``, ``_probe_done``,
        ``_release_check_done``).
        """
        if self.isWindowModified() and not self._closing:
            answer = dialogs.ask_save(
                self, "Unsaved changes", "The buffer has changes that are not saved. Save them?"
            )
            if answer == "cancel" or (answer == "save" and not self.save_file()):
                e.ignore()
                return
            self.setWindowModified(False)
        if self.worker is None and self.probe_thread is None and self.release_check is None:
            self._set_debug_log(False)
            super().closeEvent(e)
            return
        e.ignore()
        if not self._closing:
            self._closing = True
            self.statusBar().showMessage("Closing: waiting for the programmer…")
        if self.probe_thread is not None:
            self.probe_thread.requestInterruption()
        self.cancel_operation()


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("Firestarter")
    theme.apply(app, str(QSettings("firestarter", "firestarter-gui").value("theme", "dark")))
    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
