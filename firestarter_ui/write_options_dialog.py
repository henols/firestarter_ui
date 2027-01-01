"""The Write options dialog: the options that apply to the selected chip, and nothing else."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from firestarter_ui import dialogs
from firestarter_ui import write_options as wo
from firestarter_ui.chips import Chip
from firestarter_ui.write_options import WriteOptions


class WriteOptionsDialog(QDialog):
    """Edit ``options`` for ``chip``. ``options()`` gives the result after OK.

    ``can_erase`` is the erase support of ``api.chip_operations`` for the chip.
    """

    def __init__(
        self,
        chip: Chip,
        options: WriteOptions,
        parent: QWidget | None = None,
        *,
        can_erase: bool,
    ) -> None:
        super().__init__(parent)
        dialogs.no_min_max(self)
        self.setWindowTitle(f"Write options — {chip.part}")
        self._chip = chip
        self._can_erase = can_erase
        names = wo.applicable(chip, can_erase=can_erase)
        lay = QVBoxLayout(self)

        self.verify = QCheckBox("Verify after write")
        self.verify.setToolTip("Read the chip back and compare it with the data.")
        lay.addWidget(self.verify)

        self.skip_erase = QCheckBox("Skip erase")
        self.skip_erase.setToolTip(
            "Do not erase the chip before the write. Bits that are not blank stay as they are."
        )
        self.skip_erase.setVisible(wo.SKIP_ERASE in names)
        lay.addWidget(self.skip_erase)

        self.skip_sdp_unlock = QCheckBox("Skip SDP unlock")
        self.skip_sdp_unlock.setToolTip(
            "Do not send the software data protection disable sequence before the write."
        )
        self.skip_sdp_unlock.setVisible(wo.SKIP_SDP_UNLOCK in names)
        lay.addWidget(self.skip_sdp_unlock)

        self.pulse_row = QWidget()
        row = QHBoxLayout(self.pulse_row)
        row.setContentsMargins(0, 0, 0, 0)
        self.pulse = QCheckBox("Pulse width")
        self.pulse_us = QSpinBox()
        self.pulse_us.setRange(wo.PULSE_US_MIN, wo.PULSE_US_MAX)
        self.pulse_us.setSuffix(" µs")
        default = wo.default_pulse_us(chip)
        self.pulse.setToolTip(
            f"Program with this pulse width in place of the chip default ({default} µs)."
            if default
            else "Program with this pulse width in place of the chip default."
        )
        self.pulse.toggled.connect(self.pulse_us.setEnabled)
        row.addWidget(self.pulse)
        row.addWidget(self.pulse_us)
        row.addStretch(1)
        self.pulse_row.setVisible(wo.PULSE_US in names)
        lay.addWidget(self.pulse_row)

        self.vpe_as_vpp = QCheckBox("Use VPE as VPP")
        self.vpe_as_vpp.setToolTip(
            "Program through the direct VPE route in place of the VPP drop resistor."
        )
        self.vpe_as_vpp.setVisible(wo.VPE_AS_VPP in names)
        lay.addWidget(self.vpe_as_vpp)

        lay.addWidget(QLabel("The options stay set until you select another chip."))

        buttons = QDialogButtonBox(
            QDialogButtonBox.Ok | QDialogButtonBox.Cancel | QDialogButtonBox.RestoreDefaults
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        self.reset_btn = buttons.button(QDialogButtonBox.RestoreDefaults)
        self.reset_btn.clicked.connect(self.reset)
        lay.addWidget(buttons)

        self._load(wo.for_chip(options, chip, can_erase=can_erase))

    def reset(self) -> None:
        """Show the default options."""
        self._load(wo.DEFAULT)

    def _load(self, options: WriteOptions) -> None:
        self.verify.setChecked(options.verify)
        self.skip_erase.setChecked(options.skip_erase)
        self.skip_sdp_unlock.setChecked(options.skip_sdp_unlock)
        self.pulse.setChecked(options.pulse_us is not None)
        self.pulse_us.setEnabled(options.pulse_us is not None)
        self.pulse_us.setValue(options.pulse_us or wo.default_pulse_us(self._chip) or 1)
        self.vpe_as_vpp.setChecked(options.vpe_as_vpp)

    def options(self) -> WriteOptions:
        """The options the dialog shows, for the dialog's chip."""
        return wo.for_chip(
            WriteOptions(
                verify=self.verify.isChecked(),
                skip_erase=self.skip_erase.isChecked(),
                skip_sdp_unlock=self.skip_sdp_unlock.isChecked(),
                pulse_us=self.pulse_us.value() if self.pulse.isChecked() else None,
                vpe_as_vpp=self.vpe_as_vpp.isChecked(),
            ),
            self._chip,
            can_erase=self._can_erase,
        )
