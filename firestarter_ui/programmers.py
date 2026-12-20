"""Programmers on the USB bus: find them, probe them, and name them.

This module uses the firestarter package directly. The probe is a read-only identity query
(``CMD_HW_VERSION``): it sets no voltage and drives no bus line. Chip operations still run the
CLI (``runner.py``) until their safety checks move into the package.
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass, replace

from PySide6.QtCore import QThread, Signal

PROBING = "probing"
READY = "ready"
NO_FIRMWARE = "no-firmware"
OUTDATED = "outdated"

STATUS_TEXT = {
    PROBING: "Probing…",
    READY: "Ready",
    NO_FIRMWARE: "No Firestarter firmware",
    OUTDATED: "Firmware too old",
}

# The mark after a name in the programmer list.
LIST_MARK = {
    PROBING: "probing…",
    NO_FIRMWARE: "no Firestarter firmware",
    OUTDATED: "firmware too old",
}

# The firmware board id (the part after ':' in the identity) -> a name for people.
BOARD_NAMES = {
    "uno": "Arduino Uno",
    "uno328pb": "Arduino Uno (328PB)",
    "leonardo": "Arduino Leonardo",
    "micropetal": "MicroPetal Uno",
}

# The package loggers a probe can write to. A failed probe logs its reason here; the UI
# reports it, so the records do not go to stderr.
_PROBE_LOGGERS = ("Hardware", "SerialComm", "RURP", "Codec")


@dataclass(frozen=True)
class Programmer:
    port: str
    usb_name: str
    serial: str | None = None
    fw_version: str | None = None
    fw_board: str | None = None
    hw_revision: str | None = None
    status: str = PROBING
    detail: str = ""  # why a probe failed
    name: str = ""  # the display name, numbered when it is not unique

    @property
    def is_programmer(self) -> bool:
        return self.status == READY


def split_identity(identity: str | None) -> tuple[str | None, str | None]:
    """Split ``"<version>:<board>[:...]"`` into version and board."""
    if not identity or ":" not in identity:
        return (identity or None), None
    version, board = identity.split(":")[:2]
    return version.strip() or None, board.strip() or None


def discover() -> list[Programmer]:
    """The USB boards that can be programmers, sorted by port. Opens no port."""
    from firestarter import usb_boards

    found = []
    for t in usb_boards.list_targets(include_ports=True):
        if t.port is None:
            continue
        version, board = split_identity(t.firmware)
        usb_name = t.label.removesuffix(" (Firestarter firmware)")
        found.append(Programmer(t.port, usb_name, t.serial, fw_version=version, fw_board=board))
    return number_duplicates(sorted(found, key=lambda p: p.port))


class _Collect(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.errors: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        if record.levelno >= logging.ERROR:  # warnings (e.g. an unknown message ID) are noise
            self.errors.append(record.getMessage())


def probe(p: Programmer) -> Programmer:
    """Ask the board on ``p.port`` who it is. Read-only; the port is not saved."""
    from firestarter.config import ConfigManager
    from firestarter.hardware import HardwareManager

    config = ConfigManager()
    # persist=False marks the port as typed for this run: the package then probes only this
    # port, and never writes it to config.json.
    config.set_value("port", p.port, persist=False)
    collect = _Collect()
    loggers = [logging.getLogger(n) for n in _PROBE_LOGGERS]
    for lg in loggers:
        lg.addHandler(collect)
        lg.propagate = False  # keep the package's errors out of stderr; we report them
    try:
        identity = HardwareManager(config).read_programmer_identity()
    except Exception as e:  # noqa: BLE001 - any failure means "not a programmer"
        collect.errors.append(str(e))
        identity = None
    finally:
        for lg in loggers:
            lg.removeHandler(collect)
            lg.propagate = True
    detail = collect.errors[-1] if collect.errors else ""
    version, board = split_identity(identity.fw_board_identity if identity else None)
    if version is None:
        low = detail.lower()
        status = OUTDATED if ("outdated" in low or "frame version" in low) else NO_FIRMWARE
        return replace(p, status=status, detail=detail)
    return replace(
        p,
        fw_version=version,
        fw_board=board,
        hw_revision=identity.hw_revision if identity else None,
        status=READY,
        detail=detail,
    )


def display_name(p: Programmer) -> str:
    """The firmware's board name when the board answered, else the USB name."""
    if p.status == READY and p.fw_board:
        return BOARD_NAMES.get(p.fw_board, p.fw_board)
    return p.usb_name


def number_duplicates(programmers: list[Programmer]) -> list[Programmer]:
    """Name each programmer; a name that occurs more than once gets " 1", " 2"... in list order."""
    names = [display_name(p) for p in programmers]
    total = Counter(names)
    seen: Counter[str] = Counter()
    out = []
    for p, name in zip(programmers, names, strict=True):
        if total[name] > 1:
            seen[name] += 1
            name = f"{name} {seen[name]}"
        out.append(replace(p, name=name))
    return out


class ProbeThread(QThread):
    """Probes the programmers one port at a time, off the GUI thread."""

    probed = Signal(object)  # Programmer, one per port, as the results come

    def __init__(self, programmers: list[Programmer], parent=None) -> None:
        super().__init__(parent)
        self._programmers = list(programmers)

    def run(self) -> None:
        for p in self._programmers:
            if self.isInterruptionRequested():
                return
            self.probed.emit(probe(p))
