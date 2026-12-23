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
from firestarter_ui.image_files import BINARY, IHEX, SREC, ImageFormatError, LoadedImage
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
    sector = results.erase_result(RUN, EraseResult(), 0x10000)
    assert sector.headline == "Sector erase complete"
    assert ("Sector", "0x10000") in sector.facts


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


# ---- board settings ----


def _config(override=None, r1=270000, r2=44000, bandgap_mv=1100, bandgap_adc=225):
    from firestarter.api import Calibration, HardwareConfig

    return HardwareConfig(override, Calibration(r1, r2, bandgap_mv, bandgap_adc))


BOARD_RUN = Run("Board settings", None, "Arduino Uno (/dev/ttyACM0)")


def test_board_settings_stored_lists_the_changes():
    r = results.board_settings_result(
        BOARD_RUN, _config(), _config(override=4, r1=280000), {"revision": 4, "r1": 280000}
    )
    assert r.level == OK and r.headline == "Board settings stored"
    assert r.subtitle == ""  # no chip, no programmer, no port in the dialog
    assert dict(r.facts) == {
        "Revision override": "None (the detected revision) → Rev 2.2",
        "R1": "270,000 Ω → 280,000 Ω",
    }


def test_removing_the_override_is_stored():
    r = results.board_settings_result(BOARD_RUN, _config(override=3), _config(), {"revision": -1})
    assert r.level == OK
    assert dict(r.facts) == {"Revision override": "Rev 2.1 → None (the detected revision)"}


def test_a_value_the_board_did_not_store_is_an_error():
    r = results.board_settings_result(BOARD_RUN, _config(), _config(), {"r2": 50000})
    assert r.level == ERROR and "R2" in r.details[0]


def test_calibration_result_shows_the_reference_change():
    from firestarter.api import CalibrationChange

    change = CalibrationChange(_config().calibration, _config(bandgap_mv=1118).calibration, 1118)
    r = results.calibration_result(BOARD_RUN, change)
    assert r.level == OK and r.headline == "Voltage reference calibrated"
    assert dict(r.facts) == {"Reference": "1100 mV → 1118 mV", "Readings were off by": "-1.6%"}


def test_reset_result_names_the_nominal_reference():
    from firestarter.api import CalibrationChange

    change = CalibrationChange(_config(bandgap_mv=1083).calibration, None, 1100)
    r = results.calibration_result(BOARD_RUN, change)
    assert r.headline == "Voltage reference reset to nominal"
    assert dict(r.facts) == {"Reference": "1083 mV → 1100 mV"}


def test_reference_text():
    assert results.reference_text(_config().calibration) == "1100 mV (nominal)"
    assert results.reference_text(_config(bandgap_mv=1083).calibration) == "1083 mV"
    assert "fixed" in results.reference_text(_config(bandgap_adc=0).calibration)


FW_RUN = Run("Firmware", None, "Arduino Uno 1 (/dev/ttyACM0)", seconds=12.0)


def _update(outcome, current="3.3.1", latest="3.3.2", message=None):
    from firestarter.api import FirmwareUpdate

    return FirmwareUpdate(outcome, current, latest, "uno", "/dev/ttyACM0", message)


def test_firmware_result_installed_names_both_versions():
    r = results.firmware_result(FW_RUN, _update("installed"))
    assert r.level == OK and r.headline == "Firmware 3.3.2 installed"
    assert dict(r.facts) == {
        "Board": "uno",
        "Before": "3.3.1",
        "Installed": "3.3.2",
        "Time": "12.0 s",
    }
    blank = results.firmware_result(FW_RUN, _update("installed", current=None))
    assert dict(blank.facts)["Before"] == "none"


def test_firmware_results_that_install_nothing():
    assert results.firmware_result(FW_RUN, _update("up-to-date")).level == OK
    assert results.firmware_result(FW_RUN, _update("checked")).level == OK
    available = results.firmware_result(FW_RUN, _update("available", message="Set BOOT"))
    assert available.level == WARN and "Set BOOT" in available.details
    declined = results.firmware_result(FW_RUN, _update("declined"))
    assert declined.level == WARN and declined.headline == "Nothing installed"
    failed = results.firmware_result(FW_RUN, _update("failed", message="avrdude failed"))
    assert failed.level == ERROR and failed.details == ["avrdude failed"]


def test_voltage_result_names_the_rail_and_the_last_reading():
    from firestarter.api import VoltageSample

    r = results.voltage_result(
        Run("Adjust voltage", None, "x"), "VPE", VoltageSample("VPE", 24800, 5020)
    )
    assert r.level == results.OK
    assert r.headline == "VPE reading stopped"
    assert dict(r.facts) == {"Rail": "VPE", "Last reading": "24.8 V", "VCC": "5.02 V"}
    none = results.voltage_result(Run("Adjust voltage", None, "x"), "VPP", None)
    assert dict(none.facts) == {"Rail": "VPP"}


def test_with_range_puts_the_range_first():
    r = results.Result(OK, "Read", "Read complete", "sub", [("Size", "2 bytes")])
    out = results.with_range(r, 0x10, 0x11)
    assert out.facts == [("Range", "0x000010–0x000011"), ("Size", "2 bytes")]
    assert r.facts == [("Size", "2 bytes")]


def test_checksums_give_the_crc32_and_the_16_bit_sum():
    import zlib

    from firestarter_ui.results import checksums

    data = b"\xff" * 0x102
    assert checksums(b"") == [("CRC32", "0x00000000"), ("Checksum", "0x0000")]
    assert checksums(data) == [
        ("CRC32", f"0x{zlib.crc32(data):08X}"),
        ("Checksum", "0x00FE"),  # 0x102 * 0xFF = 0x100FE, kept to 16 bits
    ]


def test_ram_test():
    from firestarter.api import RamTestResult
    from firestarter.ram_test import RamTestFailure

    passed = results.ram_test_result(RUN, RamTestResult(passed=True, size=8192, seconds=1.0))
    assert (passed.level, passed.headline) == (OK, "RAM test passed")
    assert dict(passed.facts)["Tested"] == "8,192 bytes (8 KiB)"
    failure = RamTestFailure(element=7, address=0x12, expected=0x55, actual=0x54)
    failed = results.ram_test_result(
        RUN, RamTestResult(passed=False, size=8192, seconds=1.0, failure=failure)
    )
    facts = dict(failed.facts)
    assert (failed.level, failed.headline) == (ERROR, "RAM test failed: bad cell at 0x000012")
    assert (facts["Address"], facts["Expected"], facts["Read"], facts["Bad bits"]) == (
        "0x000012",
        "0x55",
        "0x54",
        "0x01",
    )
    assert facts["Background"].startswith("0x55 (2 of 4)")
    assert facts["Element"].startswith("2 of 6")
    assert failed.first_range is None
    bare = results.ram_test_result(RUN, RamTestResult(passed=False, size=8192, seconds=1.0))
    assert (bare.level, bare.headline) == (ERROR, "RAM test failed")


def test_open_file_result_in_the_chip():
    image = LoadedImage(b"\xff" * 0x10 + b"\x01", IHEX, 0x10, 0x11)
    r = results.open_file_result("rom.hex", image, _chip())
    assert r.level == OK and r.title == "Open"
    assert dict(r.facts) == {
        "Format": "Intel HEX",
        "Address range": "0x000010-0x000010",
        "Bytes": "17 bytes",
    }
    assert results.open_file_result("rom.bin", LoadedImage(b"", BINARY, 0, 0), None).level == OK


def test_open_file_result_outside_the_chip():
    image = LoadedImage(b"\xff" * 0x10010, SREC, 0xFFF0, 0x10010)
    r = results.open_file_result("rom.s28", image, _chip())
    assert r.level == WARN and r.headline == "The file has data outside the chip"
    assert dict(r.facts)["Outside the chip"] == "0x010000-0x01000F"
    assert r.first_range == (0x10000, 0x1000F)
    no_chip = results.open_file_result("rom.s28", image, None)
    assert no_chip.level == OK


def test_open_file_result_no_data():
    r = results.open_file_result("rom.hex", LoadedImage(b"", IHEX, 0, 0), _chip())
    assert r.level == WARN and r.headline == "The file has no data"


def test_file_error_result():
    r = results.file_error_result("Open", "rom.hex", ImageFormatError("Line 3: bad"))
    assert r.level == ERROR and r.headline == "Could not read the file"
    assert r.details == ["Line 3: bad"]
    saved = results.file_error_result("Save", "x", PermissionError(13, "Permission denied"))
    assert saved.headline == "Could not save the file" and saved.details == ["Permission denied"]
