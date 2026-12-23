"""The Adjust voltage window: a live reading of the VPP or VPE rail while the operator turns the
shield potentiometer.

The window shows the chip's rail and target (``firestarter.api.rail_target``) and the
acceptance window of the firmware. The reading is red outside that window. The window asks the
main window, through its signals, to start and stop the reading; the main window runs
``Session.read_voltage`` in its worker and sends each ``VoltageSample`` to ``show_sample``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from firestarter_ui import dialogs
from firestarter_ui.chip_card import NO_VALUE
from firestarter_ui.log_panel import LOG_COLORS

if TYPE_CHECKING:
    from firestarter.api import RailTarget

RAILS = ("VPP", "VPE")
OUT_OF_WINDOW_COLOR = str(LOG_COLORS["error"])


def volts(mv: int) -> str:
    """``mv`` in volts: one decimal, two when the value needs them (``23.75 V``)."""
    return f"{mv / 1000:.2f} V" if mv % 100 else f"{mv / 1000:.1f} V"


class VoltageBridge(QObject):
    """Takes a ``VoltageSample`` in any thread; ``sample`` delivers it in the receiver's thread."""

    sample = Signal(object)


class VoltageDialog(QDialog):
    start_requested = Signal(str)  # the rail to read
    stop_requested = Signal()
    rail_changed = Signal(str)  # the operator chose another rail

    def __init__(
        self, chip: str | None, target: RailTarget | None, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        dialogs.no_min_max(self)
        self.setWindowTitle("Adjust voltage")
        self.setMinimumWidth(320)
        self.target = target
        self.reading = False
        self._ready = False
        self._ready_reason = ""

        lay = QVBoxLayout(self)
        self.chip_label = QLabel(self._chip_text(chip, target))
        self.chip_label.setWordWrap(True)
        lay.addWidget(self.chip_label)

        form = QFormLayout()
        self.rail = QComboBox()
        self.rail.addItems(RAILS)
        if target is not None:
            self.rail.setCurrentText(target.rail)
        self.rail.setToolTip("The rail to read")
        form.addRow("Rail", self.rail)
        self.window_label = QLabel(
            f"{volts(target.low_mv)} – {volts(target.high_mv)}" if target else NO_VALUE
        )
        self.window_label.setToolTip(
            "Below this the firmware warns before a write; above it the write stops."
        )
        form.addRow("Window", self.window_label)
        lay.addLayout(form)

        self.value = QLabel(NO_VALUE)
        self.value.setAlignment(Qt.AlignCenter)
        font = self.value.font()
        font.setPointSizeF(font.pointSizeF() * 3)
        font.setBold(True)
        self.value.setFont(font)
        self.value.setMinimumWidth(self.value.fontMetrics().horizontalAdvance("00.00 V") + 24)
        lay.addWidget(self.value)
        self.vcc = QLabel(f"VCC {NO_VALUE}")
        self.vcc.setObjectName("muted")
        self.vcc.setAlignment(Qt.AlignCenter)
        lay.addWidget(self.vcc)

        self.status = QLabel("")
        self.status.setObjectName("muted")
        self.status.setWordWrap(True)
        lay.addWidget(self.status)

        row = QHBoxLayout()
        self.start_btn = QPushButton("Start")
        self.start_btn.setDefault(True)
        self.start_btn.clicked.connect(self._start_stop)
        row.addWidget(self.start_btn)
        row.addStretch()
        close = QPushButton("Close")
        close.clicked.connect(self.reject)
        row.addWidget(close)
        lay.addLayout(row)

        self.rail.currentTextChanged.connect(self._rail_picked)
        self._update()

    @staticmethod
    def _chip_text(chip: str | None, target: RailTarget | None) -> str:
        if target is not None:
            return f"<b>{chip or target.chip}</b> · {volts(target.target_mv)} on {target.rail}"
        if chip is not None:
            return f"<b>{chip}</b> needs no programming voltage. Choose the rail to read."
        return "No chip selected. Choose the rail to read."

    # ---- called by the main window ------------------------------------
    def set_ready(self, ready: bool, reason: str = "") -> None:
        """Whether a reading can start now, and why not."""
        self._ready, self._ready_reason = ready, reason
        self._update()

    def set_reading(self, reading: bool) -> None:
        self.reading = reading
        self._update()

    def show_sample(self, sample: Any) -> None:
        """Show one ``VoltageSample``; red when it is outside the window of the target."""
        self.value.setText(volts(sample.mv))
        self.vcc.setText(f"VCC {volts(sample.vcc_mv)}")
        color = OUT_OF_WINDOW_COLOR if self.out_of_window(sample.mv) else None
        self.value.setStyleSheet(f"color: {color};" if color else "")

    def out_of_window(self, mv: int) -> bool:
        """True when a reading of the target's rail is outside the acceptance window."""
        t = self.target
        if t is None or self.rail.currentText() != t.rail:
            return False
        return mv < t.low_mv or mv > t.high_mv

    def is_red(self) -> bool:
        return OUT_OF_WINDOW_COLOR in self.value.styleSheet()

    # ---- internal -----------------------------------------------------
    def _start_stop(self) -> None:
        if self.reading:
            self.stop_requested.emit()
        else:
            self.start_requested.emit(self.rail.currentText())

    def _rail_picked(self, rail: str) -> None:
        self.value.setStyleSheet("")
        self.rail_changed.emit(rail)

    def _update(self) -> None:
        self.start_btn.setText("Stop" if self.reading else "Start")
        self.start_btn.setEnabled(self.reading or self._ready)
        if self.reading:
            self.status.setText(f"Reading {self.rail.currentText()}… Turn the potentiometer.")
        else:
            self.status.setText("" if self._ready else self._ready_reason)
