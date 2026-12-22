"""Programmers on the USB bus: find them, probe them, and name them.

Everything goes through ``firestarter.api``: ``list_boards()`` opens no port, and
``Session(port).identify()`` is a read-only identity query: it sets no voltage and drives no
bus line. A failed probe is classified by its exception type.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace

from PySide6.QtCore import QThread, Signal

PROBING = "probing"
READY = "ready"
NO_FIRMWARE = "no-firmware"
OUTDATED = "outdated"
HOST_OUTDATED = "host-outdated"  # the firmware is newer than this firestarter package
LOADER = "loader"  # a MicroPetal in its PY32 ROM loader: no serial port, firmware install only

# The key of a board in its PY32 ROM loader. It is a USB HID device, not a serial port, so this
# is never passed to a Session as a port (``session_port``).
LOADER_PORT = "py32-rom-loader"
LOADER_NAME = "MicroPetal (loader)"

STATUS_TEXT = {
    PROBING: "Probing…",
    READY: "Ready",
    NO_FIRMWARE: "No Firestarter firmware",
    OUTDATED: "Firmware too old",
    HOST_OUTDATED: "Firestarter too old",
    LOADER: "In its loader: install the firmware",
}

# The mark after a name in the programmer list.
LIST_MARK = {
    PROBING: "probing…",
    NO_FIRMWARE: "no Firestarter firmware",
    OUTDATED: "firmware too old",
    HOST_OUTDATED: "update Firestarter",
    LOADER: "in its loader",
}

# The firmware board id (the part after ':' in the identity) -> a name for people.
BOARD_NAMES = {
    "uno": "Arduino Uno",
    "uno328pb": "Arduino Uno (328PB)",
    "leonardo": "Arduino Leonardo",
    "micropetal": "MicroPetal Uno",
}


@dataclass(frozen=True)
class Programmer:
    port: str
    usb_name: str
    serial: str | None = None
    fw_version: str | None = None
    fw_board: str | None = None
    hw_revision: str | None = None  # the revision in use, e.g. "Rev 2.1"
    hw_detected: str | None = None  # the revision the board measured, when overridden
    hw_override: bool = False
    status: str = PROBING
    detail: str = ""  # why a probe failed
    name: str = ""  # the display name, numbered when it is not unique
    usb_kind: str | None = None  # firestarter.usb_boards KIND_*, from the USB identity

    @property
    def is_programmer(self) -> bool:
        return self.status == READY

    @property
    def is_loader(self) -> bool:
        return self.port == LOADER_PORT


def session_port(p: Programmer | None) -> str | None:
    """The port a ``Session`` is made with: None for a board in its ROM loader."""
    return None if p is None or p.is_loader else p.port


def where(p: Programmer) -> str:
    """Where the board is, for the panel and the log: its port, or its USB loader."""
    return "PY32 ROM loader (USB)" if p.is_loader else p.port


OTHER_PORT_NAME = "Serial port"  # a typed-in port until its board names itself


def split_identity(identity: str | None) -> tuple[str | None, str | None]:
    """Split ``"<version>:<board>[:...]"`` into version and board."""
    if not identity or ":" not in identity:
        return (identity or None), None
    version, board = identity.split(":")[:2]
    return version.strip() or None, board.strip() or None


def discover() -> list[Programmer]:
    """The USB boards that can be programmers, sorted by port. Opens no port."""
    from firestarter.api import list_boards

    found = []
    loaders = []
    for t in list_boards(include_loader=True):
        if t.is_loader:
            loaders.append(Programmer(LOADER_PORT, LOADER_NAME, status=LOADER, usb_kind=t.kind))
            continue
        if t.port is None:
            continue
        version, board = split_identity(t.firmware)
        usb_name = t.label.removesuffix(" (Firestarter firmware)")
        found.append(
            Programmer(
                t.port, usb_name, t.serial, fw_version=version, fw_board=board, usb_kind=t.kind
            )
        )
    # One loader entry: the PY32 ROM loader takes one board at a time.
    return number_duplicates(sorted(found, key=lambda p: p.port) + loaders[:1])


def probe(p: Programmer) -> Programmer:
    """Ask the board on ``p.port`` who it is. Read-only; the port is not saved.

    A board in its ROM loader runs no firmware and has no port: it is not probed.
    """
    from firestarter.api import FirmwareFrameVersionError, FirmwareOutdatedError

    from firestarter_ui import worker

    if p.is_loader:
        return p

    try:
        info = worker.make_session(p.port).identify()
    except FirmwareFrameVersionError as e:
        status = OUTDATED if e.firmware < e.host else HOST_OUTDATED
        return replace(p, status=status, detail=str(e))
    except FirmwareOutdatedError as e:
        return replace(p, status=OUTDATED, detail=str(e))
    except Exception as e:  # noqa: BLE001 - any other failure means "not a programmer"
        return replace(p, status=NO_FIRMWARE, detail=str(e) or type(e).__name__)
    if info.firmware_version is None:
        return replace(p, status=NO_FIRMWARE, detail="The board sent no firmware version.")
    return replace(
        p,
        fw_version=info.firmware_version,
        fw_board=info.board,
        hw_revision=info.revision,
        hw_detected=info.detected,
        hw_override=info.override,
        status=READY,
        detail="",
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
