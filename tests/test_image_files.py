import pytest

from firestarter_ui import image_files as im
from firestarter_ui.image_files import BINARY, IHEX, SREC, ImageFormatError


def _ihex(kind: int, offset: int, payload: bytes) -> str:
    return im._ihex_line(kind, offset, payload)


def _parse_ihex(*lines: str) -> im.LoadedImage:
    return im.parse(("\n".join(lines) + "\n").encode(), IHEX)


def test_format_for_path():
    assert im.format_for_path("a/b/ROM.HEX") == IHEX
    assert im.format_for_path("x.ihx") == IHEX
    for ext in (".s19", ".S28", ".s37", ".srec", ".mot"):
        assert im.format_for_path("rom" + ext) == SREC
    for name in ("rom.bin", "rom", "rom.txt"):
        assert im.format_for_path(name) == BINARY


def test_binary_is_unchanged():
    image = im.parse(b"\x01\x02\x03", BINARY)
    assert (image.data, image.start, image.end) == (b"\x01\x02\x03", 0, 3)


def test_ihex_known_record():
    image = _parse_ihex(":0300300002337A1E", ":00000001FF")
    assert image.start == 0x30 and image.end == 0x33
    assert image.data == b"\xff" * 0x30 + b"\x02\x33\x7a"


def test_ihex_gaps_are_ff():
    image = _parse_ihex(_ihex(0, 0x100, b"\xaa\xbb"), _ihex(0, 0x110, b"\xcc"), ":00000001FF")
    assert image.start == 0x100 and image.end == 0x111
    assert len(image.data) == 0x111
    assert image.data[:0x100] == b"\xff" * 0x100
    assert image.data[0x100:0x102] == b"\xaa\xbb"
    assert image.data[0x102:0x110] == b"\xff" * 14
    assert image.data[0x110] == 0xCC


def test_ihex_extended_addresses():
    image = _parse_ihex(_ihex(2, 0, b"\x10\x00"), _ihex(0, 0x10, b"\x01"), ":00000001FF")
    assert image.start == 0x10010
    image = _parse_ihex(_ihex(4, 0, b"\x00\x01"), _ihex(0, 0x20, b"\x02"))
    assert image.start == 0x10020 and image.data[-1] == 2


def test_ihex_start_records_ignored_and_eof_stops():
    image = _parse_ihex(
        _ihex(3, 0, b"\x00\x00\x00\x00"),
        _ihex(5, 0, b"\x00\x00\x00\x00"),
        _ihex(0, 0, b"\x01"),
        ":00000001FF",
        "garbage after the end",
    )
    assert image.data == b"\x01"


def test_ihex_empty_file():
    image = _parse_ihex(":00000001FF")
    assert (image.data, image.start, image.end) == (b"", 0, 0)
    assert im.parse(b"", IHEX).data == b""


@pytest.mark.parametrize(
    ("lines", "message"),
    [
        (["", "0300300002337A1E"], "Line 2: an Intel HEX record starts with ':'"),
        ([":0300300002337A1F"], "Line 1: the checksum is wrong"),
        ([":0400300002337A1E"], "Line 1: the byte count"),
        ([":0300300002337A1"], "Line 1: the record has an odd number"),
        ([":03003000023G7A1E"], "Line 1: the record is not hex digits"),
        ([_ihex(6, 0, b"")], "Line 1: unknown record type 06"),
        ([_ihex(4, 0, b"\x01\x00"), _ihex(0, 0, b"\x01")], "Line 2: address 0x1000000"),
    ],
)
def test_ihex_errors(lines, message):
    with pytest.raises(ImageFormatError, match=message.replace("(", r"\(")):
        _parse_ihex(*lines)


def test_overlap_is_an_error():
    with pytest.raises(ImageFormatError, match="Line 2: the record overlaps the record on line 1"):
        _parse_ihex(_ihex(0, 0x10, b"\x01\x02\x03"), _ihex(0, 0x12, b"\x04"))


def test_not_text():
    with pytest.raises(ImageFormatError, match="not a text file"):
        im.parse(b"\xff\xfe", IHEX)


def test_srec_known_records():
    text = (
        "S00F000068656C6C6F202020202000003C\n"
        "S11F00007C0802A6900100049421FFF07C6C1B787C8C23783C6000003863000026\n"
        "S5030001FB\n"
        "S9030000FC\n"
    )
    image = im.parse(text.encode(), SREC)
    assert image.start == 0 and image.end == 28
    assert image.data[:4] == bytes.fromhex("7C0802A6")


@pytest.mark.parametrize("kind", [1, 2, 3])
def test_srec_address_widths(kind):
    width = kind + 1
    line = im._srec_line(kind, 0x123, width, b"\x55\x66")
    image = im.parse(line.encode(), SREC)
    assert image.start == 0x123 and image.data[0x123:] == b"\x55\x66"


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ("X1030000FC", "Line 1: an S-record starts with 'S'"),
        ("S4030000FC", "Line 1: unknown record type S4"),
        ("S1030000FD", "Line 1: the checksum is wrong"),
        ("S1040000FC", "Line 1: the byte count"),
    ],
)
def test_srec_errors(line, message):
    with pytest.raises(ImageFormatError, match=message):
        im.parse(line.encode(), SREC)


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 0x10000, 0x10010])
@pytest.mark.parametrize("name", ["rom.hex", "rom.srec", "rom.s37", "rom.bin"])
def test_round_trip(tmp_path, size, name):
    data = bytes((i * 7 + 3) & 0xFF for i in range(size))
    path = str(tmp_path / name)
    fmt = im.save(path, data)
    assert fmt == im.format_for_path(name)
    image = im.load(path)
    assert image.data == data
    assert image.fmt == fmt


def test_ihex_writes_extended_records():
    out = im.dump(bytes(0x10010), IHEX).decode().splitlines()
    assert out[0] == ":020000040000FA"
    assert ":020000040001F9" in out
    assert out[-1] == ":00000001FF"
    assert all(line == line.upper() for line in out)


def test_ihex_small_file_has_no_extended_record():
    out = im.dump(bytes(16), IHEX).decode().splitlines()
    assert out == [":10000000" + "00" * 16 + "F0", ":00000001FF"]


def test_srec_width_by_extension():
    assert im.dump(b"\x01", SREC, "a.s19").decode().splitlines()[1].startswith("S1")
    assert im.dump(b"\x01", SREC, "a.s28").decode().splitlines()[1].startswith("S2")
    assert im.dump(b"\x01", SREC, "a.s37").decode().splitlines()[1].startswith("S3")
    lines = im.dump(bytes(0x10001), SREC, "a.srec").decode().splitlines()
    assert lines[1].startswith("S2") and lines[-1].startswith("S8")


def test_s19_refuses_more_than_64k():
    with pytest.raises(ImageFormatError, match="use .srec"):
        im.dump(bytes(0x10001), SREC, "a.s19")
