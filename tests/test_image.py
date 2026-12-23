import pytest

from firestarter_ui import image


def test_fit_pads_a_short_image_with_ff():
    assert image.fit(b"\x01\x02", 4) == b"\x01\x02\xff\xff"


def test_fit_pads_with_the_fill_byte():
    assert image.fit(b"\x01", 3, fill=0x00) == b"\x01\x00\x00"


def test_fit_places_the_image_at_the_offset():
    assert image.fit(b"\x01\x02", 6, offset=2) == b"\xff\xff\x01\x02\xff\xff"


def test_fit_truncates_a_long_image():
    assert image.fit(bytes(range(8)), 4) == bytes(range(4))
    assert image.dropped(8, 4, 0) == 4


def test_fit_cuts_what_does_not_fit_after_the_offset():
    assert image.fit(b"\x01\x02\x03", 4, offset=2) == b"\xff\xff\x01\x02"
    assert image.dropped(3, 4, 2) == 1


def test_fit_of_an_exact_image_is_the_image():
    data = bytes(range(16))
    assert image.fit(data, 16) == data
    assert image.dropped(16, 16, 0) == 0


@pytest.mark.parametrize(
    "kwargs", [{"offset": 4}, {"offset": -1}, {"fill": 0x100}, {"fill": -1}, {"size": 0}]
)
def test_fit_refuses_bad_arguments(kwargs):
    args = {"size": 4, **kwargs}
    with pytest.raises(ValueError):
        image.fit(b"\x00", **args)


def test_split_exact_parts():
    assert image.split(bytes(range(8)), 4) == [bytes(range(4)), bytes(range(4, 8))]


def test_split_pads_the_last_part():
    assert image.split(b"\x01\x02\x03", 2) == [b"\x01\x02", b"\x03\xff"]
    assert image.split(b"\x01\x02\x03", 2, fill=0) == [b"\x01\x02", b"\x03\x00"]


def test_split_of_nothing_is_no_parts():
    assert image.split(b"", 4) == []


def test_split_refuses_a_zero_part_size():
    with pytest.raises(ValueError):
        image.split(b"\x00", 0)


def test_deinterleave_even_and_odd():
    assert image.deinterleave(b"\x00\x01\x02\x03\x04\x05") == [b"\x00\x02\x04", b"\x01\x03\x05"]


def test_deinterleave_odd_length():
    assert image.deinterleave(b"\x00\x01\x02") == [b"\x00\x02", b"\x01"]


def test_split_after_deinterleave():
    even, odd = image.deinterleave(bytes(range(8)))
    assert image.split(even, 2) == [b"\x00\x02", b"\x04\x06"]
    assert image.split(odd, 2) == [b"\x01\x03", b"\x05\x07"]
