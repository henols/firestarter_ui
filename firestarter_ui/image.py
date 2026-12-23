"""Binary image edits for a chip: fit to the chip size, split into parts, split byte lanes.

No Qt. Each function takes bytes and returns new bytes; the input is never changed.
"""

from __future__ import annotations

ERASED = 0xFF  # the byte value of an erased EPROM cell


def _check_fill(fill: int) -> None:
    if not 0 <= fill <= 0xFF:
        raise ValueError(f"fill byte must be 0x00-0xFF, not {fill:#x}")


def fit(data: bytes, size: int, offset: int = 0, fill: int = ERASED) -> bytes:
    """Return exactly ``size`` bytes: ``fill``, with ``data`` placed at ``offset``.

    The bytes of ``data`` that do not fit before ``size`` are cut off.
    """
    if size <= 0:
        raise ValueError(f"size must be positive, not {size}")
    if not 0 <= offset < size:
        raise ValueError(f"offset must be 0-{size - 1:#x}, not {offset:#x}")
    _check_fill(fill)
    body = data[: size - offset]
    return bytes([fill]) * offset + body + bytes([fill]) * (size - offset - len(body))


def dropped(data_len: int, size: int, offset: int) -> int:
    """The number of bytes that ``fit`` cuts off."""
    return max(0, offset + data_len - size)


def split(data: bytes, part_size: int, fill: int = ERASED) -> list[bytes]:
    """Split ``data`` into ``part_size`` parts. ``fill`` pads the last part to ``part_size``."""
    if part_size <= 0:
        raise ValueError(f"part size must be positive, not {part_size}")
    _check_fill(fill)
    parts = [data[i : i + part_size] for i in range(0, len(data), part_size)]
    if parts and len(parts[-1]) < part_size:
        parts[-1] += bytes([fill]) * (part_size - len(parts[-1]))
    return parts


def deinterleave(data: bytes, lanes: int = 2) -> list[bytes]:
    """Split ``data`` into byte lanes: lane ``i`` holds the bytes at ``i``, ``i + lanes``, …

    With two lanes, lane 0 is the even bytes and lane 1 the odd bytes of a 16-bit bus.
    """
    if lanes < 1:
        raise ValueError(f"lanes must be 1 or more, not {lanes}")
    return [data[i::lanes] for i in range(lanes)]
