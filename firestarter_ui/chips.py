"""Chip catalogue: a Qt table model over the EPROM database, and a search/filter proxy."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from firestarter.protocols import SRAM_PROTOCOL_IDS
from PySide6.QtCore import (
    QAbstractTableModel,
    QModelIndex,
    QSortFilterProxyModel,
    Qt,
)

COLUMNS = ("Part", "Manufacturer", "Type", "Size", "Pins")
ALL = "All"


@dataclass(frozen=True)
class Chip:
    part: str  # primary part number
    aliases: str  # every part number the row answers to
    manufacturer: str
    kind: str  # UV-EPROM / EEPROM / Flash/EEPROM / SRAM
    size: int  # bytes
    pins: int
    vpp_mv: int
    vcc_mv: int
    pinout: str
    protocol: int
    cli_name: str  # what to pass to the firestarter CLI
    non_volatile: bool = False  # an SRAM-class part that keeps its data without power
    can_erase: bool = False  # the package sets FLAG_CAN_ERASE for this row
    pulse_us: int = 0  # database program pulse width; 0 selects the firmware default
    search_text: str = field(default="", compare=False)

    @property
    def is_ram(self) -> bool:
        """True for an SRAM-class protocol: the parts that the RAM test runs on."""
        return self.protocol in SRAM_PROTOCOL_IDS


def format_size(size: int) -> str:
    if size >= 1024 * 1024 and size % (1024 * 1024) == 0:
        return f"{size // (1024 * 1024)} MiB"
    if size >= 1024 and size % 1024 == 0:
        return f"{size // 1024} KiB"
    return f"{size} B"


_KEEP_UPPER = {"EPROM", "EEPROM", "SRAM", "NOR", "NVRAM"}
_PROPER = {"INTEL"}


def protocol_name(protocol: int) -> str:
    """Return a readable protocol name, e.g. 0x07 -> "EPROM 28-pin".

    The names come from the CLI's generated protocol table. A CLI without the table, or a
    protocol not in it, gives the number.
    """
    try:
        from firestarter.protocols import PROTOCOLS
    except ImportError:
        return f"0x{protocol:02X}"
    entry = PROTOCOLS.get(protocol)
    if entry is None:
        return f"0x{protocol:02X}"
    words = []
    for i, word in enumerate(entry[0].removeprefix("PROTO_").split("_")):
        if m := re.fullmatch(r"(\d+)PIN", word):
            words.append(f"{m[1]}-pin")
        elif word in _KEEP_UPPER or any(ch.isdigit() for ch in word):
            words.append(word)
        elif word in _PROPER or i == 0:
            words.append(word.capitalize())
        else:
            words.append(word.lower())
    return " ".join(words)


def load_chips(db=None) -> list[Chip]:
    """Every chip row of the database. ``db`` is an ``EpromDatabase``; None loads one."""
    if db is None:
        from firestarter.database import EpromDatabase

        db = EpromDatabase()
    from firestarter.erase_support import erase_accepted

    qualified = db.names_needing_qualifier()
    chips: list[Chip] = []
    for manufacturer, rows in db.proms.items():
        for row in rows:
            electrical = row.get("electrical", {})
            programming = row.get("programming", {})
            part_numbers = row.get("part_number", "")
            primary = part_numbers.split(",")[0].strip()
            cli_name = qualified.get((manufacturer, part_numbers), primary)
            kind = electrical.get("type", "")
            chips.append(
                Chip(
                    part=primary,
                    aliases=part_numbers,
                    manufacturer=manufacturer,
                    kind=kind,
                    size=int(electrical.get("size_bytes", 0)),
                    pins=int(electrical.get("pin_count", 0)),
                    vpp_mv=int(electrical.get("vpp_mv", 0)),
                    vcc_mv=int(electrical.get("vcc_mv", 0)),
                    pinout=row.get("pinout", ""),
                    protocol=int(programming.get("algorithm", 0)),
                    cli_name=cli_name,
                    non_volatile=bool(electrical.get("non_volatile", False)),
                    can_erase=erase_accepted(kind, programming.get("algorithm"), row.get("pinout")),
                    pulse_us=int(programming.get("pulse_duration_us") or 0),
                    search_text=f"{part_numbers} {manufacturer} {kind}".lower(),
                )
            )
    chips.sort(key=lambda c: (c.part.lower(), c.manufacturer.lower()))
    return chips


class ChipModel(QAbstractTableModel):
    def __init__(self, chips: list[Chip], parent=None) -> None:
        super().__init__(parent)
        self._chips = chips

    def chip_at(self, row: int) -> Chip:
        return self._chips[row]

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self._chips)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):  # noqa: N802
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return COLUMNS[section]
        return None

    def data(self, index: QModelIndex, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        chip = self._chips[index.row()]
        col = index.column()
        if role == Qt.DisplayRole:
            return (
                chip.part,
                chip.manufacturer,
                chip.kind,
                format_size(chip.size),
                str(chip.pins),
            )[col]
        if role == Qt.UserRole:  # sort key
            return (
                chip.part.lower(),
                chip.manufacturer.lower(),
                chip.kind,
                chip.size,
                chip.pins,
            )[col]
        if role == Qt.TextAlignmentRole and col in (3, 4):
            return int(Qt.AlignRight | Qt.AlignVCenter)
        return None


class ChipFilter(QSortFilterProxyModel):
    """Every whitespace-separated search term must appear in part/aliases/manufacturer/type."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setSortRole(Qt.UserRole)
        self._terms: list[str] = []
        self._kind = ALL
        self._pins = ALL

    def set_text(self, text: str) -> None:
        self._terms = text.lower().split()
        self.invalidateFilter()

    def set_kind(self, kind: str) -> None:
        self._kind = kind
        self.invalidateFilter()

    def set_pins(self, pins: str) -> None:
        self._pins = pins
        self.invalidateFilter()

    def filterAcceptsRow(self, row: int, parent: QModelIndex) -> bool:  # noqa: N802
        chip = self.sourceModel().chip_at(row)
        if self._kind != ALL and chip.kind != self._kind:
            return False
        if self._pins != ALL and str(chip.pins) != self._pins:
            return False
        return all(t in chip.search_text for t in self._terms)

    def lessThan(self, left, right) -> bool:  # noqa: N802
        return left.data(Qt.UserRole) < right.data(Qt.UserRole)
