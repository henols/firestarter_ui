from firestarter_ui import programmers
from firestarter_ui.programmers import (
    HOST_OUTDATED,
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
    from firestarter import api
    from firestarter.usb_boards import Target

    monkeypatch.undo()  # the conftest stubs discover(); test the real one
    monkeypatch.setattr(
        api,
        "list_boards",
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
    assert [p.port for p in ps] == ["/dev/ttyACM1", "/dev/ttyACM2", programmers.LOADER_PORT]
    assert ps[0].usb_name == "Firestarter PY32F071"
    assert (ps[0].fw_version, ps[0].fw_board) == ("3.3.2b8", "micropetal")
    assert ps[1].serial == "55A"
    assert [p.usb_kind for p in ps] == ["firestarter", "uno", "py32-loader"]
    assert all(p.status == programmers.PROBING for p in ps[:2])
    loader = ps[2]  # a board in its ROM loader: listed, never a port
    assert loader.is_loader and loader.status == programmers.LOADER
    assert loader.name == programmers.LOADER_NAME
    assert programmers.session_port(loader) is None
    assert programmers.where(loader) == "PY32 ROM loader (USB)"
    assert programmers.probe(loader) is loader  # not probed: it runs no firmware


def _info(identity, hardware):
    from firestarter.api import ProgrammerInfo

    return ProgrammerInfo.from_identity("/dev/ttyACM0", identity, hardware)


def test_probe_asks_a_session_on_that_port_only(fake_session):
    fake_session.results["identify"] = _info(
        "3.3.2b8:uno", "Rev 2.1 (override), Detected HW: Rev 2.0-class"
    )
    p = programmers.probe(Programmer("/dev/ttyACM0", "Arduino Uno"))
    assert [(c[0], c[1]) for c in fake_session.calls] == [("identify", "/dev/ttyACM0")]
    assert (p.status, p.fw_version, p.fw_board) == (READY, "3.3.2b8", "uno")
    assert (p.hw_revision, p.hw_detected, p.hw_override) == ("Rev 2.1", "Rev 2.0-class", True)
    assert p.detail == ""


def test_the_real_session_saves_no_port(monkeypatch):
    """``worker.make_session`` makes a Session that keeps its port to itself."""
    import firestarter.config

    from firestarter_ui import worker

    monkeypatch.undo()  # the conftest stubs make_session; test the real one

    def no_save(self):
        raise AssertionError("a probe must not write config.json")

    monkeypatch.setattr(firestarter.config.ConfigManager, "_save_config", no_save)
    s = worker.make_session("/dev/ttyACM9")
    assert s.port == "/dev/ttyACM9"
    assert s.config.is_transient("port")


def test_probe_marks_a_board_without_firestarter_firmware(fake_session):
    from firestarter.api import ProgrammerNotFoundError

    fake_session.raises["identify"] = ProgrammerNotFoundError("no response on /dev/ttyUSB0")
    p = programmers.probe(Programmer("/dev/ttyUSB0", "USB serial board (CH340)"))
    assert p.status == NO_FIRMWARE
    assert "no response" in p.detail


def test_probe_marks_outdated_firmware(fake_session):
    from firestarter.api import FirmwareOutdatedError

    fake_session.raises["identify"] = FirmwareOutdatedError("Firmware 3.2.0 is outdated.")
    p = programmers.probe(Programmer("/dev/ttyACM2", "Arduino Uno"))
    assert p.status == OUTDATED


def test_probe_tells_which_side_of_a_frame_version_mismatch_is_older(fake_session):
    from firestarter.api import FirmwareFrameVersionError

    fake_session.raises["identify"] = FirmwareFrameVersionError("frame", firmware=1, host=2)
    assert programmers.probe(Programmer("/dev/ttyACM2", "Uno")).status == OUTDATED
    fake_session.raises["identify"] = FirmwareFrameVersionError("frame", firmware=3, host=2)
    assert programmers.probe(Programmer("/dev/ttyACM2", "Uno")).status == HOST_OUTDATED


def test_probe_survives_an_exception(fake_session):
    fake_session.raises["identify"] = OSError("port busy")
    p = programmers.probe(Programmer("/dev/ttyACM2", "Arduino Uno"))
    assert p.status == NO_FIRMWARE
    assert p.detail == "port busy"
