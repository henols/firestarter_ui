"""Runs one firestarter operation off the GUI thread, through ``firestarter.api``.

The worker makes a ``Session`` on the chosen port, calls the operation, and sends the
progress, the notices and the typed result (or the typed exception) to the GUI as signals.
Nothing here reads the package log.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QThread, Signal

# (session, on_progress, on_notice, cancel) -> result
Operation = Callable[[Any, Callable[[Any], None], Callable[[Any], None], threading.Event], Any]


def make_session(port: str | None, db: Any = None) -> Any:
    """A ``firestarter.api.Session`` on ``port``. Tests replace this function."""
    from firestarter.api import Session

    return Session(port, db=db)


class OperationWorker(QThread):
    progress = Signal(int)  # percent
    notice = Signal(str, str)  # level ("info" / "warn"), text
    succeeded = Signal(object)  # the result of the operation
    failed = Signal(object)  # the exception
    cancelled = Signal()

    def __init__(self, name: str, op: Operation, port: str | None, db: Any = None, parent=None):
        super().__init__(parent)
        self.name = name
        self._op = op
        self._port = port
        self._db = db
        self._cancel = threading.Event()

    def cancel(self) -> None:
        """Ask the operation to stop. It stops at its next progress step."""
        self._cancel.set()

    def is_cancelling(self) -> bool:
        return self._cancel.is_set()

    def _on_progress(self, p: Any) -> None:
        self.progress.emit(int(p.fraction * 100))

    def _on_notice(self, n: Any) -> None:
        self.notice.emit("warn" if n.level == "warning" else "info", n.text)

    def run(self) -> None:
        from firestarter.api import OperationCancelled

        try:
            session = make_session(self._port, self._db)
            result = self._op(session, self._on_progress, self._on_notice, self._cancel)
        except OperationCancelled:
            self.cancelled.emit()
        except Exception as e:  # noqa: BLE001 - every failure goes to the GUI, typed
            self.failed.emit(e)
        else:
            self.succeeded.emit(result)


def describe_error(exc: BaseException) -> tuple[str, str]:
    """The log level and the text for an exception from ``firestarter.api``."""
    from firestarter import api

    text = str(exc) or type(exc).__name__
    if isinstance(exc, api.RefusedError):
        return "warn", f"Refused: {text}"
    if isinstance(exc, api.FirmwareFrameVersionError):
        side = "the firmware" if exc.firmware < exc.host else "this program (firestarter)"
        return "error", f"{text} Update {side}."
    if isinstance(exc, api.FirmwareOutdatedError):
        return "error", f"{text} Update the firmware."
    if isinstance(exc, api.OperationFailedError):
        cause = exc.cause
        if cause is not None and str(cause) and str(cause) not in text:
            text = f"{text}: {cause}"
        return "error", text
    if isinstance(exc, api.ChipNotFoundError | api.ChipNotImplementedError):
        return "error", text
    if isinstance(exc, api.SerialError):
        return "error", f"Programmer: {text}"
    return "error", f"{type(exc).__name__}: {text}"


def describe_compare(outcome: Any, what: str) -> tuple[str, list[str]]:
    """The log level and lines for a verify or blank check ``CompareOutcome``."""
    r = outcome.result
    if outcome.match:
        return "ok", [f"{what}: OK, {r.compared:,} bytes"]
    lines = [f"{what}: {r.bad:,} bad byte(s) in {r.compared:,} bytes compared"]
    lines += [f"Mismatch 0x{m.start:06X}-0x{m.end:06X} ({m.count} bytes)" for m in r.ranges[:20]]
    more = len(r.ranges) - 20 + r.extra_ranges
    if more > 0:
        lines.append(f"… and {more:,} more range(s)")
    if r.compared < r.total:
        lines.append(f"Stopped after {r.compared:,} of {r.total:,} bytes")
    return "error", lines


def first_mismatch(outcome: Any) -> tuple[int, int] | None:
    """The first and last address of the first bad range, or None."""
    ranges = outcome.result.ranges
    return (ranges[0].start, ranges[0].end) if ranges else None
