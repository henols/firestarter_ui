"""The result builders: typed firestarter.api values in, headline, facts and details out."""

from firestarter.api import (
    ChipIdResult,
    CompareOutcome,
    CompareResult,
    EraseResult,
    FirmwareFrameVersionError,
    MismatchRange,
    OperationFailedError,
    RefusedError,
    SerialError,
    WriteResult,
)

from firestarter_ui import results
from firestarter_ui.chips import Chip
from firestarter_ui.results import ERROR, OK, WARN, Run


def _chip(part="W27C512", aliases=None, manufacturer="WINBOND"):
    return Chip(
        part=part,
        aliases=aliases or part,
        manufacturer=manufacturer,
        kind="EEPROM",
        size=65536,
        pins=28,
        vpp_mv=12000,
        vcc_mv=5000,
        pinout="DIP28_27512",
        protocol=7,
        cli_name=part,
    )


RUN = Run("Verify", _chip(), "Arduino Uno 1 (/dev/ttyACM0)", seconds=1.25)


def outcome(bad_ranges=(), total=16, compared=None, extra_ranges=0):
    ranges = [MismatchRange(a, b, b - a + 1) for a, b in bad_ranges]
    compared = total if compared is None else compared
    result = CompareResult(
        total=total,
        compared=compared,
        compared_start=0,
        compared_end=compared - 1,
        bad=sum(r.count for r in ranges),
        ranges=ranges,
        extra_ranges=extra_ranges,
        extra_bytes=0,
        aborted=False,
    )
    return CompareOutcome(match=not ranges and compared == total, result=result)


def test_the_subtitle_names_the_chip_only():
    r = results.verify_result(RUN, outcome())
    assert r.subtitle == "W27C512 · WINBOND"  # no programmer, no port
    assert RUN.started == "W27C512 on Arduino Uno 1 (/dev/ttyACM0)"  # the log line has them
    assert r.title == "Verify"
    assert dict(r.facts)["Time"] == "1.2 s"


def test_read_gives_size_checksums_and_blank():
    r = results.read_result(RUN, b"\xff" * 1024)
    facts = dict(r.facts)
    assert (r.level, r.headline) == (OK, "Read complete")
    assert facts["Size"] == "1,024 bytes (1 KiB)"
    assert facts["Blank"] == "yes (all 0xFF)"
    assert facts["Checksum"] == "0xFC00"
    assert facts["CRC32"].startswith("0x")
    assert dict(results.read_result(RUN, b"\x00\xff").facts)["Blank"] == "no"


def test_verify_ok():
    r = results.verify_result(RUN, outcome())
    assert r.level == OK and "OK" in r.headline
    assert dict(r.facts)["Region"] == "0x000000–0x00000F"
    assert r.first_range is None


def test_verify_mismatch_lists_the_ranges_with_a_cap():
    ranges = [(i * 4, i * 4) for i in range(25)]
    r = results.verify_result(RUN, outcome(ranges, total=128, extra_ranges=3))
    facts = dict(r.facts)
    assert r.level == ERROR
    assert facts["Bad bytes"] == "25"
    assert facts["Ranges"] == "28"
    assert facts["First difference"] == "0x000000"
    assert r.details[0] == "Mismatch 0x000000-0x000000 (1 byte)"
    assert len(r.details) == results.MAX_RANGES + 1
    assert r.details[-1] == "… and 8 more range(s)"
    assert r.first_range == (0, 0)


def test_a_short_compare_says_it_stopped():
    r = results.verify_result(RUN, outcome([(2, 3)], total=16, compared=8))
    assert dict(r.facts)["Compared"] == "8 of 16 bytes (stopped)"


def test_blank_check():
    assert results.blank_result(RUN, outcome()).headline == "The chip is blank"
    r = results.blank_result(RUN, outcome([(5, 6)]))
    assert (r.level, r.headline) == (ERROR, "The chip is not blank")
    assert dict(r.facts)["First at"] == "0x000005"


def test_write_verified_unverified_and_failed():
    ok = results.write_result(RUN, 2, WriteResult(verify=outcome(total=2), timing="0.1s"))
    assert (ok.level, ok.headline) == (OK, "Write complete and verified")
    assert dict(ok.facts)["Write speed"] == "0.1s"
    plain = results.write_result(RUN, 2, WriteResult(sdp_unlock_skipped=True))
    assert dict(plain.facts)["Verify"] == "not done"
    assert dict(plain.facts)["SDP unlock"] == "skipped"
    bad = results.write_result(RUN, 16, WriteResult(verify=outcome([(3, 4)])))
    assert bad.level == ERROR and bad.first_range == (3, 4)


def test_a_warning_notice_makes_an_ok_result_a_warning():
    run = Run("Write", _chip(), "x", notices=(("warn", "SDP unlock skipped: no SDP"),))
    r = results.write_result(run, 2, WriteResult())
    assert r.level == WARN
    assert r.details == ["Notes:", "SDP unlock skipped: no SDP"]


def test_chip_id_ok_and_mismatch_with_candidates():
    assert results.chip_id_result(RUN, ChipIdResult(True, 0xDA08, 0xDA08), []).level == OK
    other = _chip("27C256", "27C256,27C256A", "ATMEL")
    rows = [{"name": "27C256,27C256A", "manufacturer": "ATMEL"}]
    r = results.chip_id_result(RUN, ChipIdResult(False, 0xDA08, 0x8C, rows), [_chip(), other])
    facts = dict(r.facts)
    assert (facts["Expected"], facts["Read"], facts["Chips with this ID"]) == (
        "0xDA08",
        "0x008C",
        "1",
    )
    assert r.candidates == [other]
    none = results.chip_id_result(RUN, ChipIdResult(False, 0xDA08, 0x1), [])
    assert "No chip in the database" in none.details[0]


def test_erase():
    assert results.erase_result(RUN, EraseResult()).headline == "Erase complete"
    r = results.erase_result(RUN, EraseResult(blank=outcome([(1, 1)])))
    assert r.level == ERROR


def test_errors_by_type():
    refused = results.error_result(RUN, RefusedError("the start address is negative."))
    assert (refused.level, refused.headline) == (WARN, "Verify refused")
    assert dict(refused.facts)["Reason"] == "the start address is negative."
    failed = results.error_result(
        RUN,
        OperationFailedError(
            "Verify of W27C512 failed",
            cause=SerialError("no answer"),
            operation="verify",
            firmware_error_code=0xB2,
        ),
    )
    facts = dict(failed.facts)
    assert failed.level == ERROR
    assert (facts["Step"], facts["Programmer error"], facts["Connection"]) == (
        "verify",
        "0xB2",
        "failed",
    )
    assert "Cause: SerialError: no answer" in failed.details
    frame = results.error_result(RUN, FirmwareFrameVersionError("x", firmware=3, host=2))
    assert dict(frame.facts)["Update"] == "Firestarter (this program)"


def test_cancel_of_a_write_warns_about_the_chip():
    r = results.cancelled_result(Run("Write", _chip(), "x"))
    assert (r.level, r.headline) == (WARN, "Write cancelled")
    assert "partly" in r.details[0]
    assert results.cancelled_result(Run("Read", _chip(), "x")).details == []


def test_compare_file():
    same = results.compare_file_result("a.bin", 4, 4, [])
    assert same.level == OK
    diff = results.compare_file_result("a.bin", 4, 4, [2, 3])
    assert (diff.level, diff.first_range) == (WARN, (2, 2))
