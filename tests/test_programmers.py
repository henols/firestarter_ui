import logging

import pytest

from firestarter_ui import programmers
from firestarter_ui.programmers import (
    NO_FIRMWARE,
    OUTDATED,
    READY,
    Programmer,
    number_duplicates,
    split_identity,
)


def test_split_identity():
    assert split_identity("3.3.2b8:uno") == ("3.3.2b8", "uno")
    assert split_identity("3.3.2:leonardo:1792:512") == ("3.3.2", "leonardo")
    assert split_identity(None) == (None, None)


def test_names_come_from_the_firmware_board_and_duplicates_get_numbers():
    ps = number_duplicates(
        [
            Programmer("/dev/ttyACM0", "Arduino Uno", fw_board="uno", status=READY),
            Programmer("/dev/ttyACM1", "Firestarter PY32F071", fw_board="micropetal", status=READY),
            Programmer("/dev/ttyACM2", "Arduino Uno", fw_board="uno", status=READY),
            Programmer(
                "/dev/ttyUSB0", "USB serial board (CH340)", fw_board="uno328pb", status=READY
            ),
            Programmer("/dev/ttyUSB1", "USB serial board (CH340)", status=NO_FIRMWARE),
        ]
    )
    assert [p.name for p in ps] == [
        "Arduino Uno 1",
        "MicroPetal Uno",
        "Arduino Uno 2",
        "Arduino Uno (328PB)",
        "USB serial board (CH340)",
    ]


def test_discover_lists_usb_boards_only_sorted_and_named(monkeypatch):
    from firestarter import usb_boards
    from firestarter.usb_boards import Target

    monkeypatch.undo()  # the conftest stubs discover(); test the real one
    monkeypatch.setattr(
        usb_boards,
        "list_targets",
        lambda **kw: [
            Target("/dev/ttyACM2", "uno", "Arduino Uno", serial="55A"),
            Target(
                "/dev/ttyACM1",
                "firestarter",
                "Firestarter PY32F071 (Firestarter firmware)",
                firmware="3.3.2b8:micropetal",
            ),
            Target(None, "py32-loader", "MicroPetal Uno (bootloader)"),
        ],
    )
    ps = programmers.discover()
    assert [p.port for p in ps] == ["/dev/ttyACM1", "/dev/ttyACM2"]
    assert ps[0].usb_name == "Firestarter PY32F071"
    assert (ps[0].fw_version, ps[0].fw_board) == ("3.3.2b8", "micropetal")
    assert ps[1].serial == "55A"
    assert all(p.status == programmers.PROBING for p in ps)


class _FakeHardware:
    """Stands in for firestarter.hardware.HardwareManager: no port is opened."""

    seen: list = []
    identity = None
    error_log: str | None = None
    raises: Exception | None = None

    def __init__(self, config):
        self.config = config

    def read_programmer_identity(self):
        from firestarter.hardware import ProgrammerIdentity

        _FakeHardware.seen.append((self.config.get_value("port"), self.config.is_transient("port")))
        if _FakeHardware.raises:
            raise _FakeHardware.raises
        if _FakeHardware.error_log:
            logging.getLogger("Hardware").error(_FakeHardware.error_log)
        hw, fw = _FakeHardware.identity or (None, None)
        return ProgrammerIdentity(hw_revision=hw, fw_board_identity=fw)


@pytest.fixture
def fake_hw(monkeypatch):
    import firestarter.config
    import firestarter.hardware

    def no_save(self):
        raise AssertionError("the probe must not write config.json")

    monkeypatch.setattr(firestarter.hardware, "HardwareManager", _FakeHardware)
    monkeypatch.setattr(firestarter.config.ConfigManager, "_save_config", no_save)
    _FakeHardware.seen = []
    _FakeHardware.identity = None
    _FakeHardware.error_log = None
    _FakeHardware.raises = None
    return _FakeHardware


def test_probe_reads_the_identity_on_that_port_only_and_saves_nothing(fake_hw):
    fake_hw.identity = ("Rev 2.3", "3.3.2b8:leonardo")
    p = programmers.probe(Programmer("/dev/ttyACM0", "Arduino Leonardo"))
    assert fake_hw.seen == [("/dev/ttyACM0", True)]  # transient: this port only, not saved
    assert (p.status, p.fw_version, p.fw_board, p.hw_revision) == (
        READY,
        "3.3.2b8",
        "leonardo",
        "Rev 2.3",
    )


def test_probe_marks_a_board_without_firestarter_firmware(fake_hw):
    fake_hw.error_log = "Failed to read hardware revision: no response on /dev/ttyUSB0"
    p = programmers.probe(Programmer("/dev/ttyUSB0", "USB serial board (CH340)"))
    assert p.status == NO_FIRMWARE
    assert "no response" in p.detail


def test_probe_marks_outdated_firmware(fake_hw):
    fake_hw.error_log = "Failed to read hardware revision: Firmware version 3.2.0 is outdated."
    p = programmers.probe(Programmer("/dev/ttyACM2", "Arduino Uno"))
    assert p.status == OUTDATED


def test_probe_survives_an_exception(fake_hw):
    fake_hw.raises = OSError("port busy")
    p = programmers.probe(Programmer("/dev/ttyACM2", "Arduino Uno"))
    assert p.status == NO_FIRMWARE
    assert p.detail == "port busy"
