"""Write options: which options apply to a chip, the reset on a chip change, and the call."""

from dataclasses import replace

import pytest

from firestarter_ui import write_options as wo
from firestarter_ui.chips import Chip, load_chips
from firestarter_ui.write_options import DEFAULT, WriteOptions


def _chip(protocol=0x07, can_erase=False, pulse_us=0, part="27C256"):
    return Chip(
        part=part,
        aliases=part,
        manufacturer="TEST",
        kind="UV-EPROM",
        size=32768,
        pins=28,
        vpp_mv=12750,
        vcc_mv=5000,
        pinout="DIP28_27256",
        protocol=protocol,
        cli_name=part,
        can_erase=can_erase,
        pulse_us=pulse_us,
    )


ALL = WriteOptions(
    verify=False, skip_erase=True, skip_sdp_unlock=True, pulse_us=200, vpe_as_vpp=True
)


@pytest.mark.parametrize(
    "protocol, can_erase, expected",
    [
        (0x07, False, {wo.VERIFY, wo.PULSE_US, wo.VPE_AS_VPP}),
        (0x07, True, {wo.VERIFY, wo.SKIP_ERASE, wo.PULSE_US, wo.VPE_AS_VPP}),
        (0x08, False, {wo.VERIFY, wo.PULSE_US, wo.VPE_AS_VPP}),
        (0x0B, False, {wo.VERIFY, wo.PULSE_US}),
        (0x0D, True, {wo.VERIFY, wo.SKIP_SDP_UNLOCK}),
        (0x06, True, {wo.VERIFY, wo.SKIP_ERASE}),
        (0x10, True, {wo.VERIFY, wo.SKIP_ERASE}),
        (0x05, False, {wo.VERIFY}),
        (0x28, False, {wo.VERIFY}),
    ],
)
def test_applicable_follows_the_protocol(protocol, can_erase, expected):
    assert wo.applicable(_chip(protocol, can_erase)) == expected


def test_skip_erase_needs_an_erasable_chip():
    assert wo.SKIP_ERASE not in wo.applicable(_chip(0x10, can_erase=False))


def test_default_pulse_is_the_chip_pulse_or_the_row_fallback():
    assert wo.default_pulse_us(_chip(0x07, pulse_us=50)) == 50
    assert wo.default_pulse_us(_chip(0x07)) == 1000
    assert wo.default_pulse_us(_chip(0x08)) == 100
    assert wo.default_pulse_us(_chip(0x0B)) == 500
    assert wo.default_pulse_us(_chip(0x0D)) is None


def test_for_chip_resets_only_the_options_that_do_not_apply():
    assert wo.for_chip(ALL, _chip(0x0D, can_erase=True)) == WriteOptions(
        verify=False, skip_sdp_unlock=True
    )
    assert wo.for_chip(ALL, _chip(0x07, can_erase=True)) == replace(ALL, skip_sdp_unlock=False)
    assert wo.for_chip(ALL, _chip(0x28)) == WriteOptions(verify=False)


def test_default_kwargs_are_the_plain_verified_full_write():
    assert wo.write_kwargs(DEFAULT) == {
        "verify": True,
        "full": True,
        "skip_erase": False,
        "skip_sdp_unlock": False,
        "pulse_us": None,
        "vpe_as_vpp": False,
    }


def test_no_verify_is_not_a_full_write():
    kwargs = wo.write_kwargs(ALL)
    assert kwargs["verify"] is False
    assert kwargs["full"] is False
    assert kwargs["pulse_us"] == 200


def test_summary_names_only_the_changed_options():
    assert wo.summary(DEFAULT) == []
    assert wo.summary(ALL) == [
        "no verify",
        "skip erase",
        "skip SDP unlock",
        "pulse 200 µs",
        "VPE as VPP",
    ]


def test_load_chips_sets_can_erase_and_pulse_from_the_database():
    chips = {c.cli_name: c for c in load_chips()}
    assert chips["AM28F010"].can_erase is True
    assert chips["27128"].can_erase is False
    assert chips["SST27SF256"].pulse_us == 50
    assert all(c.pulse_us >= 0 for c in chips.values())
