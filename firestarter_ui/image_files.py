"""ROM image files: raw binary, Intel HEX and Motorola S-record. No Qt here.

A loaded image is a byte buffer where the buffer offset is the record address. The bytes that no
record sets, also the bytes below the lowest record, are 0xFF (the erased state of an EPROM).
"""

from __future__ import annotations

import os
from dataclasses import dataclass

BINARY, IHEX, SREC = "binary", "ihex", "srec"
MAX_IMAGE = 16 * 1024 * 1024  # the address bus has 24 lines
FILL = 0xFF

_IHEX_EXT = {".hex", ".ihx"}
_SREC_EXT = {".s19", ".s28", ".s37", ".srec", ".mot"}
_BINARY_EXT = "*.bin *.rom *.eprom *.img"
_IHEX_GLOB = "*.hex *.ihx"
_SREC_GLOB = "*.s19 *.s28 *.s37 *.srec *.mot"

OPEN_FILTER = (
    f"ROM images ({_BINARY_EXT} {_IHEX_GLOB} {_SREC_GLOB});;"
    f"Binary ({_BINARY_EXT});;Intel HEX ({_IHEX_GLOB});;S-record ({_SREC_GLOB});;All files (*)"
)
# (filter, the extension added to a file name that has none)
SAVE_FILTERS = [
    (f"Binary ({_BINARY_EXT})", ".bin"),
    (f"Intel HEX ({_IHEX_GLOB})", ".hex"),
    (f"S-record ({_SREC_GLOB})", ".srec"),
]

_IHEX_RECORD = 16  # data bytes in one written record
_SREC_RECORD = 32


class ImageFormatError(ValueError):
    """The file is not a valid image of its format. The message names the line."""


@dataclass(frozen=True)
class LoadedImage:
    data: bytes  # address 0 to the end of the highest record; gaps are 0xFF
    fmt: str  # BINARY, IHEX or SREC
    start: int  # the lowest address that a record sets (0 for binary)
    end: int  # the highest address that a record sets, + 1 (the size for binary)


def format_for_path(path: str) -> str:
    """The format of a file, from its extension. An unknown extension is binary."""
    ext = os.path.splitext(path)[1].lower()
    if ext in _IHEX_EXT:
        return IHEX
    if ext in _SREC_EXT:
        return SREC
    return BINARY


def describe(fmt: str) -> str:
    return {BINARY: "binary", IHEX: "Intel HEX", SREC: "S-record"}[fmt]


def load(path: str) -> LoadedImage:
    with open(path, "rb") as fh:
        raw = fh.read()
    return parse(raw, format_for_path(path))


def parse(raw: bytes, fmt: str) -> LoadedImage:
    if fmt == BINARY:
        return LoadedImage(raw, BINARY, 0, len(raw))
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ImageFormatError(f"The file is not a text file ({exc.reason})") from None
    chunks = _parse_ihex(text) if fmt == IHEX else _parse_srec(text)
    return _assemble(chunks, fmt)


def save(path: str, data: bytes) -> str:
    """Write ``data`` in the format of the file extension. Return the format."""
    fmt = format_for_path(path)
    out = dump(data, fmt, path)
    with open(path, "wb") as fh:
        fh.write(out)
    return fmt


def dump(data: bytes, fmt: str, path: str = "") -> bytes:
    """The file contents for ``data`` at address 0. For S-record, ``path`` sets the width."""
    if fmt == BINARY:
        return bytes(data)
    if fmt == IHEX:
        return _dump_ihex(data)
    return _dump_srec(data, os.path.splitext(path)[1].lower())


# ---- parsing --------------------------------------------------------------------


def _hex_bytes(line: str, lineno: int) -> bytes:
    if len(line) % 2:
        raise ImageFormatError(f"Line {lineno}: the record has an odd number of hex digits")
    try:
        return bytes.fromhex(line)
    except ValueError:
        raise ImageFormatError(f"Line {lineno}: the record is not hex digits") from None


def _check_address(address: int, size: int, lineno: int) -> None:
    if address + size > MAX_IMAGE:
        raise ImageFormatError(
            f"Line {lineno}: address 0x{address + size - 1:X} is above the 16 MiB limit"
        )


def _parse_ihex(text: str) -> list[tuple[int, bytes, int]]:
    chunks: list[tuple[int, bytes, int]] = []
    base = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        if not line.startswith(":"):
            raise ImageFormatError(f"Line {lineno}: an Intel HEX record starts with ':'")
        rec = _hex_bytes(line[1:], lineno)
        if len(rec) < 5 or len(rec) != rec[0] + 5:
            raise ImageFormatError(f"Line {lineno}: the byte count does not agree with the record")
        if sum(rec) & 0xFF:
            raise ImageFormatError(f"Line {lineno}: the checksum is wrong")
        count, offset, kind, payload = rec[0], (rec[1] << 8) | rec[2], rec[3], rec[4:-1]
        if kind == 0x00:
            if count:
                address = base + offset
                _check_address(address, count, lineno)
                chunks.append((address, bytes(payload), lineno))
        elif kind == 0x01:
            break
        elif kind in (0x02, 0x04):
            if count != 2:
                raise ImageFormatError(f"Line {lineno}: an address record has 2 data bytes")
            value = (payload[0] << 8) | payload[1]
            base = value << 4 if kind == 0x02 else value << 16
        elif kind in (0x03, 0x05):
            continue  # start address: not part of the image
        else:
            raise ImageFormatError(f"Line {lineno}: unknown record type {kind:02X}")
    return chunks


_SREC_ADDRESS = {"0": 2, "1": 2, "2": 3, "3": 4, "5": 2, "6": 3, "7": 4, "8": 3, "9": 2}


def _parse_srec(text: str) -> list[tuple[int, bytes, int]]:
    chunks: list[tuple[int, bytes, int]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        if len(line) < 2 or line[0] not in "Ss":
            raise ImageFormatError(f"Line {lineno}: an S-record starts with 'S'")
        kind = line[1]
        if kind not in _SREC_ADDRESS:
            raise ImageFormatError(f"Line {lineno}: unknown record type S{kind}")
        rec = _hex_bytes(line[2:], lineno)
        width = _SREC_ADDRESS[kind]
        if len(rec) < width + 2 or len(rec) != rec[0] + 1:
            raise ImageFormatError(f"Line {lineno}: the byte count does not agree with the record")
        if (sum(rec[:-1]) & 0xFF) ^ 0xFF != rec[-1]:
            raise ImageFormatError(f"Line {lineno}: the checksum is wrong")
        if kind in "123":
            address = int.from_bytes(rec[1 : 1 + width], "big")
            payload = bytes(rec[1 + width : -1])
            if payload:
                _check_address(address, len(payload), lineno)
                chunks.append((address, payload, lineno))
        elif kind in "789":
            break
    return chunks


def _assemble(chunks: list[tuple[int, bytes, int]], fmt: str) -> LoadedImage:
    if not chunks:
        return LoadedImage(b"", fmt, 0, 0)
    ordered = sorted(chunks, key=lambda c: c[0])
    for (a, da, la), (b, _db, lb) in zip(ordered, ordered[1:], strict=False):
        if a + len(da) > b:
            first, second = sorted((la, lb))
            raise ImageFormatError(
                f"Line {second}: the record overlaps the record on line {first} at 0x{b:X}"
            )
    start = ordered[0][0]
    end = max(a + len(d) for a, d, _ in ordered)
    buf = bytearray([FILL]) * end
    for a, d, _ in ordered:
        buf[a : a + len(d)] = d
    return LoadedImage(bytes(buf), fmt, start, end)


# ---- writing --------------------------------------------------------------------


def _ihex_line(kind: int, offset: int, payload: bytes) -> str:
    rec = bytes([len(payload), offset >> 8, offset & 0xFF, kind]) + payload
    return ":" + (rec + bytes([-sum(rec) & 0xFF])).hex().upper()


def _dump_ihex(data: bytes) -> bytes:
    lines = []
    upper = -1
    extended = len(data) > 0x10000
    for pos in range(0, len(data), _IHEX_RECORD):
        if extended and pos >> 16 != upper:
            upper = pos >> 16
            lines.append(_ihex_line(0x04, 0, upper.to_bytes(2, "big")))
        lines.append(_ihex_line(0x00, pos & 0xFFFF, data[pos : pos + _IHEX_RECORD]))
    lines.append(":00000001FF")
    return ("\n".join(lines) + "\n").encode("ascii")


def _srec_line(kind: int, address: int, width: int, payload: bytes = b"") -> str:
    body = address.to_bytes(width, "big") + payload
    rec = bytes([len(body) + 1]) + body
    return f"S{kind}" + (rec + bytes([~sum(rec) & 0xFF])).hex().upper()


def _dump_srec(data: bytes, ext: str) -> bytes:
    if ext == ".s19":
        width = 2
    elif ext == ".s28":
        width = 3
    elif ext == ".s37":
        width = 4
    else:
        width = 2 if len(data) <= 0x10000 else 3 if len(data) <= 0x1000000 else 4
    limit = 1 << (8 * width)
    if len(data) > limit:
        raise ImageFormatError(
            f"{len(data):,} bytes do not fit in {ext} records "
            f"(the limit is {limit:,} bytes; use .srec)"
        )
    data_kind = {2: 1, 3: 2, 4: 3}[width]
    lines = [_srec_line(0, 0, 2, b"firestarter")]
    count = 0
    for pos in range(0, len(data), _SREC_RECORD):
        lines.append(_srec_line(data_kind, pos, width, data[pos : pos + _SREC_RECORD]))
        count += 1
    lines.append(_srec_line(5, count, 2) if count <= 0xFFFF else _srec_line(6, count, 3))
    lines.append(_srec_line(10 - data_kind, 0, width))
    return ("\n".join(lines) + "\n").encode("ascii")
