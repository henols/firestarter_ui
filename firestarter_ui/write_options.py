"""Write options: what the operator can change for a write, and which options apply to a chip.

No Qt. The values go to ``Session.write`` as keyword arguments.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from firestarter import eprom_rows
from firestarter.sdp_capability import SDP_PROTOCOL_ID

from .chips import Chip

VERIFY = "verify"
SKIP_ERASE = "skip_erase"
SKIP_SDP_UNLOCK = "skip_sdp_unlock"
PULSE_US = "pulse_us"
VPE_AS_VPP = "vpe_as_vpp"

PULSE_US_MIN = 1
PULSE_US_MAX = 65535

# Protocols whose firmware write path erases an erasable chip first, and reads FLAG_SKIP_ERASE:
# the 27C rows, AMD unlock flash and Intel command-register flash.
_ERASE_BEFORE_WRITE = frozenset({0x06, 0x07, 0x08, 0x0B, 0x10})

# The 27C rows whose firmware VPP route is the drop resistor. The 24-pin row (0x0B) already
# programs through the direct VPE route, so VPE as VPP changes nothing there.
_DROP_RESISTOR_ROUTE = frozenset({0x07, 0x08})


@dataclass(frozen=True)
class WriteOptions:
    verify: bool = True
    skip_erase: bool = False
    skip_sdp_unlock: bool = False
    pulse_us: int | None = None
    vpe_as_vpp: bool = False


DEFAULT = WriteOptions()


def applicable(chip: Chip, *, can_erase: bool) -> frozenset[str]:
    """The options that change the write of ``chip``.

    ``can_erase`` is the erase support of ``api.chip_operations`` for the chip.
    """
    names = {VERIFY}
    if can_erase and chip.protocol in _ERASE_BEFORE_WRITE:
        names.add(SKIP_ERASE)
    if chip.protocol == SDP_PROTOCOL_ID:
        names.add(SKIP_SDP_UNLOCK)
    if chip.protocol in eprom_rows.EPROM_ROWS:
        names.add(PULSE_US)
    if chip.protocol in _DROP_RESISTOR_ROUTE:
        names.add(VPE_AS_VPP)
    return frozenset(names)


def default_pulse_us(chip: Chip) -> int | None:
    """The pulse width the firmware uses without an override, or None when no pulse applies."""
    if chip.pulse_us:
        return chip.pulse_us
    row = eprom_rows.EPROM_ROWS.get(chip.protocol)
    return row[2] if row else None


def for_chip(options: WriteOptions, chip: Chip, *, can_erase: bool) -> WriteOptions:
    """``options`` with each option that does not apply to ``chip`` set back to its default."""
    names = applicable(chip, can_erase=can_erase)
    return replace(
        options,
        **{
            name: getattr(DEFAULT, name)
            for name in (SKIP_ERASE, SKIP_SDP_UNLOCK, PULSE_US, VPE_AS_VPP)
            if name not in names
        },
    )


def write_kwargs(options: WriteOptions) -> dict[str, Any]:
    """The ``Session.write`` keyword arguments. A write without verify cannot be a full write."""
    return {
        "verify": options.verify,
        "full": options.verify,
        "skip_erase": options.skip_erase,
        "skip_sdp_unlock": options.skip_sdp_unlock,
        "pulse_us": options.pulse_us,
        "vpe_as_vpp": options.vpe_as_vpp,
    }


def summary(options: WriteOptions) -> list[str]:
    """The options that are not at their default, in words. Empty for the defaults."""
    words = []
    if not options.verify:
        words.append("no verify")
    if options.skip_erase:
        words.append("skip erase")
    if options.skip_sdp_unlock:
        words.append("skip SDP unlock")
    if options.pulse_us is not None:
        words.append(f"pulse {options.pulse_us} µs")
    if options.vpe_as_vpp:
        words.append("VPE as VPP")
    return words
