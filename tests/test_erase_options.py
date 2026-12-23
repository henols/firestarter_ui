"""The Erase dialog: sector erase only for a chip that can erase a sector, and no blank check
after a sector erase."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from firestarter_ui.chips import Chip  # noqa: E402
from firestarter_ui.erase_options import (  # noqa: E402
    NO_SECTOR_ZERO,
    EraseDialog,
    EraseOptions,
    parse_sector,
    supports_sector_erase,
)


@pytest.fixture
def app():
    return QApplication.instance() or QApplication([])


def _chip(protocol):
    return Chip(
        part="AM29F040",
        aliases="AM29F040",
        manufacturer="AMD",
        kind="Flash/EEPROM",
        size=524288,
        pins=32,
        vpp_mv=0,
        vcc_mv=5000,
        pinout="DIP32_29F040",
        protocol=protocol,
        cli_name="AM29F040",
    )


def test_only_the_nor_unlock_family_erases_a_sector():
    assert supports_sector_erase(_chip(0x06))
    for protocol in (0x07, 0x0D, 0x10, 0x99):
        assert not supports_sector_erase(_chip(protocol)), hex(protocol)


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("0x10000", 0x10000),
        (" 4096 ", 4096),
        ("", None),
        ("zz", None),
        ("-1", None),
        ("0", None),
        ("0x0", None),
    ],
)
def test_parse_sector(text, value):
    assert parse_sector(text) == value


def test_parse_sector_refuses_an_address_past_the_chip():
    assert parse_sector("0x7FFFF", 0x80000) == 0x7FFFF
    assert parse_sector("0x80000", 0x80000) is None


def test_sector_zero_keeps_erase_off(app):
    """At address 0 the firmware erases the whole chip, so sector 0 is not a sector erase."""
    d = EraseDialog(_chip(0x06))
    assert d.sector_radio is not None and d.sector_edit is not None
    d.sector_radio.setChecked(True)
    for text in ("0", "0x0"):
        d.sector_edit.setText(text)
        assert not d.erase_btn.isEnabled(), text
        assert d.sector_edit.toolTip() == NO_SECTOR_ZERO
    d.sector_edit.setText("0x80000")  # the chip is 0x80000 bytes
    assert not d.erase_btn.isEnabled()
    d.sector_edit.setText("0x10000")
    assert d.erase_btn.isEnabled()
    assert d.sector_edit.toolTip() != NO_SECTOR_ZERO
    d.close()


def test_sector_erase_turns_off_the_blank_check(app):
    d = EraseDialog(_chip(0x06))
    assert d.sector_radio is not None and d.sector_edit is not None
    assert d.options() == EraseOptions(None, False)
    assert d.erase_btn.isEnabled() and not d.sector_edit.isEnabled()

    d.blank.setChecked(True)
    d.sector_radio.setChecked(True)
    assert not d.blank.isChecked() and not d.blank.isEnabled()
    assert d.sector_edit.isEnabled()
    assert not d.erase_btn.isEnabled()  # no address yet
    d.sector_edit.setText("zz")
    assert not d.erase_btn.isEnabled()
    d.sector_edit.setText("0x10000")
    assert d.erase_btn.isEnabled()
    assert d.options() == EraseOptions(0x10000, False)

    d.chip_radio.setChecked(True)
    assert d.blank.isEnabled() and d.erase_btn.isEnabled()
    assert d.options() == EraseOptions(None, False)
    d.close()


def test_no_sector_controls_for_a_chip_erase_only_part(app):
    d = EraseDialog(_chip(0x07))
    assert d.sector_radio is None and d.sector_edit is None
    d.blank.setChecked(True)
    assert d.options() == EraseOptions(None, True)
    d.close()


def test_cancel_is_the_default_and_no_minimize_or_maximize(app):
    from PySide6.QtWidgets import QDialogButtonBox

    d = EraseDialog(_chip(0x06))
    assert d.buttons.button(QDialogButtonBox.Cancel).isDefault()
    flags = d.windowFlags()
    assert flags & Qt.WindowCloseButtonHint
    assert not flags & Qt.WindowMinimizeButtonHint
    assert not flags & Qt.WindowMaximizeButtonHint
    d.close()
