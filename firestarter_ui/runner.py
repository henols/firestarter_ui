"""Runs the ``firestarter`` CLI as a child process.

Every hardware operation goes through the CLI rather than calling the operator
classes directly, so the GUI inherits all of its safety checks and refusals.
"""

from __future__ import annotations

import re
import sys

from PySide6.QtCore import QObject, QProcess, QProcessEnvironment, Signal

_PERCENT = re.compile(r"(\d{1,3})\s*%")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def clean(text: str) -> str:
    return _ANSI.sub("", text)


def classify(line: str) -> str:
    low = line.lower()
    if any(w in low for w in ("error", "failed", "refused", "mismatch", "abort")):
        return "error"
    if any(w in low for w in ("warn", "caution")):
        return "warn"
    if any(w in low for w in ("success", "verified", "complete", "ok", "blank")):
        return "ok"
    return "info"


class Runner(QObject):
    line = Signal(str)
    progress = Signal(int)
    started = Signal(list)
    finished = Signal(int, bool)  # exit code, crashed/cancelled

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._proc: QProcess | None = None
        self._buf = ""
        self._cancelled = False

    def busy(self) -> bool:
        return self._proc is not None

    def run(self, args: list[str], port: str | None = None) -> bool:
        if self._proc is not None:
            return False
        full = ["-m", "firestarter.main"]
        if port:
            full += ["-p", port]
        full += args
        proc = QProcess(self)
        env = QProcessEnvironment.systemEnvironment()
        env.insert("PYTHONUNBUFFERED", "1")
        env.insert("NO_COLOR", "1")
        env.insert("TERM", "dumb")
        proc.setProcessEnvironment(env)
        proc.setProcessChannelMode(QProcess.MergedChannels)
        proc.readyReadStandardOutput.connect(self._read)
        proc.finished.connect(self._done)
        self._proc, self._buf, self._cancelled = proc, "", False
        self.started.emit(["firestarter", *full[2:]])
        proc.start(sys.executable, full)
        return True

    def cancel(self) -> None:
        if self._proc is not None:
            self._cancelled = True
            self._proc.terminate()

    def _read(self) -> None:
        if self._proc is None:
            return
        self._buf += bytes(self._proc.readAllStandardOutput()).decode(errors="replace")
        # tqdm redraws with \r; treat both as line ends
        parts = re.split(r"[\r\n]", self._buf)
        self._buf = parts.pop()
        for part in parts:
            self._emit(part)

    def _emit(self, raw: str) -> None:
        text = clean(raw).rstrip()
        if not text:
            return
        match = _PERCENT.search(text)
        if match:
            self.progress.emit(min(100, int(match.group(1))))
            if "|" in text:  # a progress bar redraw: don't flood the log
                return
        self.line.emit(text)

    def _done(self, code: int, status) -> None:
        self._read()
        if self._buf:
            self._emit(self._buf)
        crashed = self._cancelled or status != QProcess.NormalExit
        proc, self._proc = self._proc, None
        if proc is not None:
            proc.deleteLater()
        self.finished.emit(code, crashed)
