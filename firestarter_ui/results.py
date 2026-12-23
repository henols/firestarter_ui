"""What an operation's result means to the operator: one ``Result`` for each outcome.

The builders take the typed values of ``firestarter.api`` (bytes, ``CompareOutcome``,
``ChipIdResult``, ``WriteResult``, ``EraseResult`` and the exceptions) and make the headline,
the facts and the details that the result dialog and the log show. No Qt here.
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass, field, replace
from typing import Any

from firestarter_ui.chips import Chip, format_size
from firestarter_ui.image_files import BINARY, LoadedImage, describe

OK, WARN, ERROR = "ok", "warn", "error"
MAX_RANGES = 20  # mismatch ranges listed in the details; the rest are counted


@dataclass(frozen=True)
class Run:
    """One operation as it ran: its name, the chip, where, how long, and the notices."""

    title: str  # "Read", "Verify", ...
    chip: Chip | None
    where: str  # "Arduino Uno 1 (/dev/ttyACM0)"
    seconds: float | None = None
    notices: tuple[tuple[str, str], ...] = ()  # (level "info"/"warn", text)

    @property
    def subtitle(self) -> str:
        """The chip, for the result dialog. The programmer and the port are only in the log."""
        return f"{self.chip.part} · {self.chip.manufacturer}" if self.chip else ""

    @property
    def started(self) -> str:
        """The log line at the start: the chip, the programmer and the port."""
        return f"{self.chip.part} on {self.where}" if self.chip else self.where


@dataclass(frozen=True)
class Result:
    level: str  # OK, WARN or ERROR
    title: str  # the operation: the dialog's window title
    headline: str  # "Verify failed"
    subtitle: str  # "W27C512 on Arduino Uno 1 (/dev/ttyACM0)"
    facts: list[tuple[str, str]] = field(default_factory=list)
    details: list[str] = field(default_factory=list)
    first_range: tuple[int, int] | None = None  # the first bad range, to show in the hex view
    candidates: list[Chip] = field(default_factory=list)  # the chips with the ID that was read

    def summary(self) -> str:
        """The headline and the facts on one line, for the log."""
        facts = ", ".join(f"{k}: {v}" for k, v in self.facts)
        return f"{self.headline} — {facts}" if facts else self.headline


def _finish(run: Run, level: str, headline: str, facts, details=(), **extra) -> Result:
    facts = list(facts)
    details = list(details)
    if run.seconds is not None:
        facts.append(("Time", f"{run.seconds:.1f} s"))
    if run.notices:
        if details:
            details.append("")
        details.append("Notes:")
        details += [text for _, text in run.notices]
        if level == OK and any(lv == WARN for lv, _ in run.notices):
            level = WARN
    return Result(level, run.title, headline, run.subtitle, facts, details, **extra)


def hex_id(value: int | None) -> str:
    return "–" if value is None else f"0x{value:04X}"


def _addr(value: int) -> str:
    return f"0x{value:06X}"


def _bytes(n: int) -> str:
    return f"{n:,} bytes" + (f" ({format_size(n)})" if n >= 1024 else "")


def _range_lines(r: Any) -> list[str]:
    lines = [
        f"Mismatch {_addr(m.start)}-{_addr(m.end)} ({m.count:,} byte{'s' * (m.count != 1)})"
        for m in r.ranges
    ]
    if len(lines) > MAX_RANGES:
        lines = lines[:MAX_RANGES]
    more = len(r.ranges) - len(lines) + r.extra_ranges
    if more > 0:
        lines.append(f"… and {more:,} more range(s)")
    return lines


def _first_range(r: Any) -> tuple[int, int] | None:
    return (r.ranges[0].start, r.ranges[0].end) if r.ranges else None


def _compare_facts(r: Any, first_label: str) -> list[tuple[str, str]]:
    facts = [("Bad bytes", f"{r.bad:,}"), ("Ranges", f"{len(r.ranges) + r.extra_ranges:,}")]
    if r.ranges:
        facts.append((first_label, _addr(r.ranges[0].start)))
    compared = f"{r.compared:,} bytes"
    if r.compared < r.total:
        compared = f"{r.compared:,} of {r.total:,} bytes (stopped)"
    facts.append(("Compared", compared))
    return facts


def _region(r: Any) -> str:
    if r.compared == 0:
        return "–"
    return f"{_addr(r.compared_start)}–{_addr(r.compared_end)}"


def with_range(result: Result, start: int, end: int) -> Result:
    """The result with the address range the operation used as its first fact."""
    return replace(result, facts=[("Range", f"{_addr(start)}–{_addr(end)}"), *result.facts])


# ---- chip operations -------------------------------------------------------


def checksums(data: bytes) -> list[tuple[str, str]]:
    """The CRC32 and the 16-bit byte sum of ``data``."""
    return [("CRC32", f"0x{zlib.crc32(data):08X}"), ("Checksum", f"0x{sum(data) & 0xFFFF:04X}")]


def read_result(run: Run, data: bytes) -> Result:
    blank = bool(data) and data.count(0xFF) == len(data)
    return _finish(
        run,
        OK,
        "Read complete",
        [
            ("Size", _bytes(len(data))),
            *checksums(data),
            ("Blank", "yes (all 0xFF)" if blank else "no"),
        ],
    )


def verify_result(run: Run, outcome: Any) -> Result:
    r = outcome.result
    if outcome.match:
        return _finish(
            run,
            OK,
            "Verify OK: the chip matches the buffer",
            [("Compared", _bytes(r.compared)), ("Region", _region(r))],
        )
    return _finish(
        run,
        ERROR,
        "Verify failed: the chip does not match the buffer",
        _compare_facts(r, "First difference"),
        _range_lines(r),
        first_range=_first_range(r),
    )


def blank_result(run: Run, outcome: Any) -> Result:
    r = outcome.result
    if outcome.match:
        return _finish(
            run,
            OK,
            "The chip is blank",
            [("Checked", _bytes(r.compared)), ("Region", _region(r))],
        )
    return _finish(
        run,
        ERROR,
        "The chip is not blank",
        [("Not 0xFF", f"{r.bad:,} bytes"), *_compare_facts(r, "First at")[1:]],
        _range_lines(r),
    )


def write_result(run: Run, size: int, result: Any) -> Result:
    facts = [("Written", _bytes(size))]
    if result.timing:
        facts.append(("Write speed", result.timing))
    if result.sdp_unlock_skipped:
        facts.append(("SDP unlock", "skipped"))
    verify = result.verify
    if verify is None:
        facts.append(("Verify", "not done"))
        return _finish(run, OK, "Write complete", facts)
    if verify.match:
        facts.append(("Verify", "OK"))
        if result.verify_timing:
            facts.append(("Verify speed", result.verify_timing))
        return _finish(run, OK, "Write complete and verified", facts)
    r = verify.result
    facts += [("Verify", "FAILED"), *_compare_facts(r, "First difference")]
    return _finish(
        run,
        ERROR,
        "Write done, but the verify failed",
        facts,
        _range_lines(r),
        first_range=_first_range(r),
    )


def matching_chips(candidates: list[Any], chips: list[Chip]) -> list[Chip]:
    """The chips of the chip list that the ``ChipIdResult`` candidate rows name."""
    found: list[Chip] = []
    for row in candidates:
        for c in chips:
            if (
                c.aliases == row.get("name")
                and c.manufacturer == row.get("manufacturer")
                and c not in found
            ):
                found.append(c)
    return found


def chip_id_result(run: Run, result: Any, chips: list[Chip]) -> Result:
    if result.match:
        return _finish(run, OK, "Chip ID OK", [("Chip ID", hex_id(result.expected))])
    found = matching_chips(result.candidates, chips)
    facts = [
        ("Expected", hex_id(result.expected)),
        ("Read", hex_id(result.detected)),
        ("Chips with this ID", str(len(found))),
    ]
    details = [f"{c.part} — {c.manufacturer}" for c in found] or [
        "No chip in the database has this ID. Check that the chip sits correctly in the socket."
    ]
    return _finish(
        run,
        ERROR,
        "Chip ID mismatch: this is not the selected chip",
        facts,
        details,
        candidates=found,
    )


def erase_result(run: Run, result: Any, sector: int | None = None) -> Result:
    if sector is not None:
        return _finish(run, OK, "Sector erase complete", [("Sector", f"0x{sector:X}")])
    blank = result.blank
    if blank is None:
        return _finish(run, OK, "Erase complete", [("Blank check", "not done")])
    if blank.match:
        return _finish(
            run,
            OK,
            "Erase complete: the chip is blank",
            [("Checked", _bytes(blank.result.compared))],
        )
    r = blank.result
    return _finish(
        run,
        ERROR,
        "Erase done, but the chip is not blank",
        [("Not 0xFF", f"{r.bad:,} bytes"), *_compare_facts(r, "First at")[1:]],
        _range_lines(r),
    )


def ram_test_result(run: Run, result: Any) -> Result:
    if result.passed:
        return _finish(
            run,
            OK,
            "RAM test passed",
            [("Tested", _bytes(result.size)), ("Test", "March C-, 4 data backgrounds")],
        )
    f = result.failure
    if f is None:
        return _finish(run, ERROR, "RAM test failed", [("Tested", _bytes(result.size))])
    from firestarter.ram_test import describe_element

    background, element = describe_element(f.element)
    return _finish(
        run,
        ERROR,
        f"RAM test failed: bad cell at {_addr(f.address)}",
        [
            ("Address", _addr(f.address)),
            ("Expected", f"0x{f.expected:02X}"),
            ("Read", f"0x{f.actual:02X}"),
            ("Bad bits", f"0x{f.bad_bits:02X}"),
            ("Background", background),
            ("Element", element),
        ],
    )


# ---- board settings --------------------------------------------------------------

NO_OVERRIDE = "None (the detected revision)"


def override_text(config: Any) -> str:
    """The revision override of a ``HardwareConfig``, for the operator."""
    return config.revision_override_name or NO_OVERRIDE


def ohm(value: int) -> str:
    return f"{value:,} Ω"


def reference_text(cal: Any) -> str:
    """The voltage reference of a ``Calibration``."""
    if not cal.calibratable:
        return f"{cal.reference_mv} mV, fixed (no calibration)"
    return f"{cal.bandgap_mv} mV" + (" (nominal)" if cal.nominal else "")


def board_settings_result(run: Run, before: Any, after: Any, sent: dict[str, int]) -> Result:
    """``set_hardware_config(**sent)`` ran, and the board then reported ``after``."""
    rows = [
        ("revision", "Revision override", override_text, lambda c: c.revision_override),
        ("r1", "R1", lambda c: ohm(c.calibration.r1), lambda c: c.calibration.r1),
        ("r2", "R2", lambda c: ohm(c.calibration.r2), lambda c: c.calibration.r2),
    ]
    facts = []
    not_stored = []
    for key, label, show, value in rows:
        if key not in sent:
            continue
        facts.append((label, f"{show(before)} → {show(after)}"))
        wanted = None if key == "revision" and sent[key] == -1 else sent[key]
        if value(after) != wanted:
            not_stored.append(label)
    if not_stored:
        return _finish(
            run,
            ERROR,
            "The board did not store the settings",
            facts,
            [f"Not stored: {', '.join(not_stored)}. The values are what the board reports now."],
        )
    return _finish(run, OK, "Board settings stored", facts)


def calibration_result(run: Run, change: Any) -> Result:
    """A ``CalibrationChange`` from ``calibrate`` or ``reset_calibration``."""
    before = f"{change.before.bandgap_mv} mV" if change.before is not None else "–"
    reset = change.after is None  # reset_calibration does not read the value back
    headline = "Voltage reference reset to nominal" if reset else "Voltage reference calibrated"
    facts = [("Reference", f"{before} → {change.bandgap_mv} mV")]
    if not reset and change.before is not None and change.bandgap_mv:
        off = change.before.bandgap_mv / change.bandgap_mv - 1  # readings scale with the reference
        facts.append(("Readings were off by", f"{off:+.1%}"))
    return _finish(run, OK, headline, facts)


def voltage_result(run: Run, rail: str, last: Any) -> Result:
    """A ``read_voltage`` that ended: the rail and its last ``VoltageSample`` (None: no sample)."""
    facts = [("Rail", rail)]
    if last is not None:
        facts += [
            ("Last reading", f"{last.mv / 1000:.1f} V"),
            ("VCC", f"{last.vcc_mv / 1000:.2f} V"),
        ]
    return _finish(run, OK, f"{rail} reading stopped", facts)


# ---- firmware --------------------------------------------------------------------


def firmware_result(run: Run, update: Any) -> Result:
    """What ``Session.update_firmware`` did (a ``FirmwareUpdate``)."""
    facts = []
    if update.board:
        facts.append(("Board", update.board))
    before = update.current_version or "none"
    outcome = update.outcome
    if outcome == "installed":
        facts += [("Before", before), ("Installed", update.latest_version or "–")]
        return _finish(run, OK, f"Firmware {update.latest_version or ''} installed".strip(), facts)
    if outcome == "up-to-date":
        facts.append(("Installed", before))
        return _finish(run, OK, "The firmware is already this version", facts)
    if outcome == "available":
        facts.append(("Release", update.latest_version or "–"))
        details = [update.message] if update.message else []
        return _finish(run, WARN, "Put the board in its loader first", facts, details)
    if outcome == "declined":
        details = ["A question was answered no, so nothing was installed."]
        return _finish(run, WARN, "Nothing installed", facts, details)
    details = [update.message] if update.message else []
    if outcome == "checked":
        facts.append(("Installed", before))
        return _finish(run, OK, "Nothing to install", facts, details)
    return _finish(run, ERROR, "The firmware was not installed", facts, details)  # "failed"


# ---- failures ----------------------------------------------------------------


def error_result(run: Run, exc: BaseException) -> Result:
    """A failed operation, from the exception type."""
    from firestarter import api

    text = str(exc) or type(exc).__name__
    if isinstance(exc, api.RefusedError):
        return _finish(
            run,
            WARN,
            f"{run.title} refused",
            [("Reason", text)],
            ["Nothing was sent to the programmer."],
        )
    if isinstance(exc, api.FirmwareFrameVersionError):
        side = "the firmware" if exc.firmware < exc.host else "Firestarter (this program)"
        return _finish(
            run,
            ERROR,
            "The firmware and this program do not match",
            [
                ("Firmware frame", str(exc.firmware)),
                ("Program frame", str(exc.host)),
                ("Update", side),
            ],
            [text],
        )
    if isinstance(exc, api.FirmwareOutdatedError):
        return _finish(run, ERROR, "The firmware is too old", [("Update", "the firmware")], [text])
    if isinstance(exc, api.OperationFailedError):
        facts = []
        if exc.operation:
            facts.append(("Step", exc.operation))
        if exc.firmware_error_code is not None:
            facts.append(("Programmer error", f"0x{exc.firmware_error_code:02X}"))
        if exc.transport:
            facts.append(("Connection", "failed"))
        if exc.landed:
            facts.append(("Data written", "yes"))
        details = [text]
        if exc.cause is not None:
            details.append(f"Cause: {type(exc.cause).__name__}: {exc.cause}")
        return _finish(run, ERROR, f"{run.title} failed", facts, details)
    if isinstance(exc, api.ChipNotFoundError | api.ChipNotImplementedError):
        return _finish(run, ERROR, f"{run.title} not possible for this chip", [], [text])
    if isinstance(exc, api.SerialError):
        return _finish(run, ERROR, "No contact with the programmer", [], [text])
    return _finish(run, ERROR, f"{run.title} failed", [], [f"{type(exc).__name__}: {text}"])


def cancelled_result(run: Run) -> Result:
    details = []
    if run.title in ("Write", "Erase"):
        details.append("The chip can be partly changed. Do the operation again before you use it.")
    return _finish(run, WARN, f"{run.title} cancelled", [], details)


# ---- local operations ------------------------------------------------------------


def open_file_result(name: str, image: LoadedImage, chip: Chip | None) -> Result:
    facts = [("Format", describe(image.fmt))]
    if image.end > image.start:
        facts.append(("Address range", f"{_addr(image.start)}-{_addr(image.end - 1)}"))
    facts.append(("Bytes", _bytes(len(image.data))))
    if image.fmt != BINARY and image.end == 0:
        return Result(WARN, "Open", "The file has no data", name, facts)
    if chip is not None and chip.size and image.end > chip.size:
        first = max(image.start, chip.size)
        facts += [
            ("Chip size", _bytes(chip.size)),
            ("Outside the chip", f"{_addr(first)}-{_addr(image.end - 1)}"),
        ]
        details = [f"Only {_addr(0)}-{_addr(chip.size - 1)} fits in the {chip.part}."]
        return Result(
            WARN,
            "Open",
            "The file has data outside the chip",
            name,
            facts,
            details,
            first_range=(first, image.end - 1),
        )
    return Result(OK, "Open", "Opened", name, facts)


def file_error_result(action: str, name: str, exc: Exception) -> Result:
    """A file that could not be read or written. ``action`` is "Open", "Save" or "Compare"."""
    text = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
    verb = {"Save": "save"}.get(action, "read")
    return Result(ERROR, action, f"Could not {verb} the file", name, [], [text])


def compare_file_result(name: str, buffer_size: int, ref_size: int, diffs: list[int]) -> Result:
    facts = [
        ("Buffer", _bytes(buffer_size)),
        ("File", _bytes(ref_size)),
        ("Differing bytes", f"{len(diffs):,}"),
    ]
    if diffs:
        facts.append(("First difference", _addr(diffs[0])))
    first = (diffs[0], diffs[0]) if diffs else None
    if not diffs and buffer_size == ref_size:
        return Result(OK, "Compare", "The buffer and the file are the same", name, facts)
    level = WARN if diffs or buffer_size != ref_size else OK
    headline = "The buffer and the file differ" if diffs else "The sizes differ"
    return Result(level, "Compare", headline, name, facts, first_range=first)
