"""The Board settings dialog: the values the programmer stores, and controls to change them.

The board stores a shield revision override, the VPE divider resistors R1 and R2, and the
voltage reference (the bandgap; only a board that takes a calibration). The dialog shows a
``firestarter.api.HardwareConfig`` and asks the window, through its signals, to write. The
window runs every board access in its worker thread and calls ``load`` with what the board
reports, and ``set_busy`` around each access.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDoubleSpinBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from firestarter_ui import dialogs, results

if TYPE_CHECKING:
    from firestarter.api import HardwareConfig

REMOVE_OVERRIDE = -1  # the revision code that removes the override (set_hardware_config)
MEASURED_5V = (4.0, 5.5)  # the meter reading the Calibrate field takes, in volts


class BoardSettingsDialog(QDialog):
    # dict: the set_hardware_config keywords that changed; bool: close the dialog when stored
    apply_requested = Signal(object, bool)
    calibrate_requested = Signal(float)  # the measured 5V pin, in volts
    reset_requested = Signal()  # restore the nominal voltage reference

    def __init__(self, board: str, detected: str | None, parent: QWidget | None = None) -> None:
        from firestarter import api

        super().__init__(parent)
        dialogs.no_min_max(self)
        self.setWindowTitle(f"Board settings — {board}")
        self.config: HardwareConfig | None = None
        self._busy = False
        lay = QVBoxLayout(self)

        rev = QGroupBox("Shield revision")
        form = QFormLayout(rev)
        self.detected = QLabel(detected or "–")
        form.addRow("Detected", self.detected)
        self.override = QComboBox()
        self.override.addItem(results.NO_OVERRIDE, None)
        for code, name in api.REVISION_OVERRIDES.items():
            self.override.addItem(name, code)
        self.override.setToolTip(
            "The revision the board uses in place of the one it detects. "
            "Set it when the board cannot tell its revision (Rev 2.1, Rev 2.2)."
        )
        form.addRow("Override", self.override)
        lay.addWidget(rev)

        div = QGroupBox("VPE divider")
        form = QFormLayout(div)
        self.r1 = self._ohm_box(api.R1_RANGE)
        self.r2 = self._ohm_box(api.R2_RANGE)
        form.addRow("R1", self.r1)
        form.addRow("R2", self.r2)
        lay.addWidget(div)

        ref = QGroupBox("Voltage reference")
        form = QFormLayout(ref)
        self.reference = QLabel("–")
        form.addRow("Stored", self.reference)
        self.measured = QDoubleSpinBox()
        self.measured.setRange(*MEASURED_5V)
        self.measured.setDecimals(3)
        self.measured.setSingleStep(0.01)
        self.measured.setValue(5.0)
        self.measured.setSuffix(" V")
        self.measured.setToolTip("Measure the 5V pin of the board with a multimeter")
        self.calibrate = QPushButton("Calibrate")
        self.calibrate.clicked.connect(lambda: self.calibrate_requested.emit(self.measured.value()))
        row = QHBoxLayout()
        row.addWidget(self.measured)
        row.addWidget(self.calibrate)
        form.addRow("Measured 5V pin", row)
        self.reset = QPushButton(f"Reset to nominal ({api.BANDGAP_NOMINAL_MV} mV)")
        self.reset.clicked.connect(self.reset_requested.emit)
        form.addRow("", self.reset)
        lay.addWidget(ref)

        self.status = QLabel("Reading the board…")
        lay.addWidget(self.status)
        buttons = QHBoxLayout()
        buttons.addStretch()
        self.ok = QPushButton("OK")
        self.ok.setDefault(True)
        self.ok.setToolTip("Write the changes, and close when the board has stored them")
        self.ok.clicked.connect(lambda: self._apply(close=True))
        self.apply = QPushButton("Apply")
        self.apply.setToolTip("Write the changes, and keep the window open")
        self.apply.clicked.connect(lambda: self._apply(close=False))
        close = QPushButton("Close")
        close.setToolTip("Close without writing the changes")
        close.clicked.connect(self.reject)
        buttons.addWidget(self.ok)
        buttons.addWidget(self.apply)
        buttons.addWidget(close)
        lay.addLayout(buttons)

        for box in (self.r1, self.r2):
            box.valueChanged.connect(self._update)
        self.override.currentIndexChanged.connect(self._update)
        self._update()

    @staticmethod
    def _ohm_box(bounds: tuple[int, int]) -> QSpinBox:
        box = QSpinBox()
        box.setRange(*bounds)
        box.setSingleStep(100)
        box.setGroupSeparatorShown(True)
        box.setSuffix(" Ω")
        box.setToolTip(f"{bounds[0]:,}–{bounds[1]:,} Ω")
        return box

    # ---- state ----------------------------------------------------------
    def load(self, config: HardwareConfig) -> None:
        """Show what the board reports; the fields start from these values."""
        self.config = config
        cal = config.calibration
        self.override.setCurrentIndex(max(self.override.findData(config.revision_override), 0))
        self.r1.setValue(cal.r1)
        self.r2.setValue(cal.r2)
        self.reference.setText(results.reference_text(cal))
        self.status.setText("")
        self._update()

    def set_busy(self, busy: bool, text: str = "") -> None:
        self._busy = busy
        if text or busy:
            self.status.setText(text)
        self._update()

    def changes(self) -> dict[str, Any]:
        """The ``set_hardware_config`` keywords whose field differs from the board."""
        if self.config is None:
            return {}
        out: dict[str, Any] = {}
        override = self.override.currentData()
        if override != self.config.revision_override:
            out["revision"] = REMOVE_OVERRIDE if override is None else override
        if self.r1.value() != self.config.calibration.r1:
            out["r1"] = self.r1.value()
        if self.r2.value() != self.config.calibration.r2:
            out["r2"] = self.r2.value()
        return out

    def _update(self) -> None:
        loaded = self.config is not None and not self._busy
        fields: tuple[QWidget, ...] = (self.override, self.r1, self.r2)
        for field in fields:
            field.setEnabled(loaded)
        self.apply.setEnabled(loaded and bool(self.changes()))
        self.ok.setEnabled(not self._busy)
        calibratable = loaded and self.config is not None and self.config.calibration.calibratable
        reference: tuple[QWidget, ...] = (self.measured, self.calibrate, self.reset)
        for control in reference:
            control.setEnabled(calibratable)

    def _apply(self, close: bool) -> None:
        changed = self.changes()
        if changed:
            self.apply_requested.emit(changed, close)
        elif close:
            self.accept()  # nothing to write
